import logging
import os
import re
import subprocess
import socket
import struct
import time

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from mapper.mapper import Mapper, HarnessError
from mapper.parameter_store import ParameterStore
from learner.alphabet import OutputSymbol
from CASE.alphabet import CaseInputSymbol, CaseOutputSymbol

logger = logging.getLogger(__name__)

_TRANSLATE = {
    OutputSymbol.CASE_SESSION_STARTED:          CaseOutputSymbol.CASE_SESSION_STARTED,
    OutputSymbol.CASE_SIGMA1_SENT:               CaseOutputSymbol.CASE_SIGMA1_SENT,
    OutputSymbol.CASE_ESTABLISHED:               CaseOutputSymbol.CASE_ESTABLISHED,
    OutputSymbol.CASE_COMMISSIONING_COMPLETE:    CaseOutputSymbol.CASE_COMMISSIONING_COMPLETE,
    OutputSymbol.AUTH_FAILED:                    CaseOutputSymbol.AUTH_FAILED,
    OutputSymbol.SESSION_ERROR:                  CaseOutputSymbol.SESSION_ERROR,
    OutputSymbol.INVALID_STATE:                  CaseOutputSymbol.INVALID_STATE,
    OutputSymbol.TIMEOUT:                        CaseOutputSymbol.TIMEOUT,
}

_FABRIC_COMMISSIONER_POOL = ["gamma"] + [str(i) for i in range(4, 20)]

_MANUAL_PAIRING_CODE = "34970112332"

_BATCH_SIZE_ENV = int(os.environ.get("ADD_FABRIC_BATCH", "0"))
_BATCH_SIZE_FALLBACK = 3

_CLASSIFY_TAIL_CHARS = 4000

_FABRIC_HEADROOM = int(os.environ.get("FABRIC_HEADROOM", "1"))

_CHIPTOOL_ALPHA_NODE_ID = 0x1B669
_POISON_MSG_COUNTER = 0xFFFFFFF0

_COUNTER_INS_BLOCKED_PATTERNS = (
    r"CHIP_ERROR_MESSAGE_COUNTER_OUT_OF_WINDOW",
    r"Message counter.*not fresh",
    r"exchange.*timeout",
    r"CHIP Error.*0x00000032",
    r"CHIP Error.*0x0000002F",
    r"Failed.*send",
    r"No response.*timeout",
)
_COUNTER_INS_SUCCESS_PATTERN = r"status = 0x00 \(SUCCESS\)"


def _forge_and_send_counter_ins(secret_hex: str, salt_hex: str, psid_hex: str, target_ip: str) -> None:
    secret = bytes.fromhex(secret_hex)
    salt   = bytes.fromhex(salt_hex)
    session_id  = int(psid_hex, 16)
    src_node_id = _CHIPTOOL_ALPHA_NODE_ID
    dst_node_id = 0x0000000000000001

    hkdf = HKDF(algorithm=hashes.SHA256(), length=48, salt=salt, info=b"SessionKeys")
    key_material = hkdf.derive(secret)
    i2r_key = key_material[0:16]

    msg_flags = 0x05
    sec_flags = 0x00

    header  = struct.pack('<B', msg_flags)
    header += struct.pack('<H', session_id)
    header += struct.pack('<B', sec_flags)
    header += struct.pack('<I', _POISON_MSG_COUNTER)
    header += struct.pack('<Q', src_node_id)
    header += struct.pack('<Q', dst_node_id)

    nonce  = struct.pack('<B', sec_flags)
    nonce += struct.pack('<I', _POISON_MSG_COUNTER)
    nonce += struct.pack('<Q', src_node_id)

    plaintext = b'\x00' * 16
    aesccm = AESCCM(i2r_key, tag_length=16)
    ciphertext_with_tag = aesccm.encrypt(nonce, plaintext, header)
    packet = header + ciphertext_with_tag

    info = socket.getaddrinfo(target_ip, 5540, 0, socket.SOCK_DGRAM)
    family, socktype, proto, _canon, sockaddr = info[0]
    sock = socket.socket(family, socktype, proto)
    try:
        sock.sendto(packet, sockaddr)
        logger.debug("CASE_COUNTER_INS: forged packet sent session_id=0x%s counter=0x%08X",
                   psid_hex, _POISON_MSG_COUNTER)
    finally:
        sock.close()


def _classify_fabric_add(combined: str) -> str:
    low = combined.lower()[-_CLASSIFY_TAIL_CHARS:]
    if "failed device attestation" in low or "0x00000020" in low:
        return "SESSION_ERROR"
    if "0x0000000b" in low or "no memory" in low or "tablefull" in low or "table full" in low:
        return "TABLE_FULL"
    if "commissioning complete for node id" in low and "success" in low:
        return "ADDED"
    if "run command failure" in low:
        return "SESSION_ERROR"
    return "SESSION_ERROR"


_BUSY_MARKERS = ("received busy status report", "0x000000db")
_BUSY_WAIT_RE = re.compile(r"minimum wait time:\s*(\d+)\s*ms", re.I)
_BUSY_WAIT_CAP_S = 60.0


def _busy_wait_seconds(combined: str):
    low = combined.lower()
    if not any(m in low for m in _BUSY_MARKERS):
        return None
    m = _BUSY_WAIT_RE.search(combined)
    ms = int(m.group(1)) if m else 38448
    return min(ms / 1000.0 + 1.0, _BUSY_WAIT_CAP_S)


_FABRIC_ADD_MARKERS = ("commissioning complete for node id", "0x0000000b", "no memory", "tablefull", "table full",
                       "failed device attestation", "run command failure") \
                      + _BUSY_MARKERS

_WINDOW_MARKERS = ("successfully opened pairing window",
                   "failed to open pairing window") + _BUSY_MARKERS


def _write_or_die(mapper: Mapper, cmd: str) -> None:
    try:
        mapper.proc.stdin.write(cmd + "\n")
        mapper.proc.stdin.flush()
    except (BrokenPipeError, OSError, ValueError) as e:
        raise HarnessError(f"chip-tool write failed for {cmd!r}: {e}") from e


def _check_alive(mapper: Mapper, cmd: str) -> None:
    poll = getattr(mapper.proc, "poll", None)
    rc = poll() if callable(poll) else None
    if rc is not None:
        raise HarnessError(f"chip-tool exited (rc={rc}) while running {cmd!r}")


def _send_until_any(mapper: Mapper, cmd: str, markers=_FABRIC_ADD_MARKERS,
                    timeout: float = 200, poll_interval: float = 0.2) -> str:
    with mapper._buf_lock:
        mapper._buffer.clear()
    _write_or_die(mapper, cmd)
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(poll_interval)
        with mapper._buf_lock:
            joined = "\n".join(mapper._buffer)
        if any(m in joined.lower() for m in markers):
            break
        _check_alive(mapper, cmd)
    with mapper._buf_lock:
        return "\n".join(mapper._buffer)


def _send_until_pattern(mapper: Mapper, cmd: str, patterns, timeout: float = 200,
                        poll_interval: float = 0.2) -> str:
    with mapper._buf_lock:
        mapper._buffer.clear()
    _write_or_die(mapper, cmd)
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(poll_interval)
        with mapper._buf_lock:
            joined = "\n".join(mapper._buffer)
        if any(re.search(p, joined, re.IGNORECASE) for p in patterns):
            break
        _check_alive(mapper, cmd)
    with mapper._buf_lock:
        return "\n".join(mapper._buffer)


class CaseMapper:
    def __init__(self, store: ParameterStore, base_mapper: Mapper):
        self.store = store
        self.base  = base_mapper
        self._fabric_pool = list(_FABRIC_COMMISSIONER_POOL)
        self._cached_batch = None
        self._cached_capacity = None
        self._next_fabric_node_id = 2

    def execute(self, symbol: CaseInputSymbol) -> CaseOutputSymbol:
        handlers = {
            CaseInputSymbol.CASE_START_SESSION:               self.base._case_start_session,
            CaseInputSymbol.CASE_SEND_SIGMA1:                 self.base._case_send_sigma1,
            CaseInputSymbol.CASE_SEND_SIGMA3:                 self.base._case_send_sigma3,
            CaseInputSymbol.CASE_SEND_COMMISSIONING_COMPLETE: self.base._case_send_commissioning_complete,
            CaseInputSymbol.CASE_ADD_FABRIC:                  self._case_add_fabric,
            CaseInputSymbol.CASE_COUNTER_INS:                 self._case_counter_ins,
        }
        try:
            out = handlers[symbol]()
        except HarnessError:
            raise
        except Exception:
            logger.exception("exception in CASE handler for %s", symbol)
            return CaseOutputSymbol.SESSION_ERROR

        if isinstance(out, CaseOutputSymbol):
            return out
        return _TRANSLATE.get(out, CaseOutputSymbol.SESSION_ERROR)

    def _beta_read_int(self, attr, key):
        beta_dir = os.environ.get("BETA_DIR", "/tmp/openwindow_tapo")
        out = self._oneshot(["operationalcredentials", "read", attr, "1", "0",
                             "--commissioner-name", "beta",
                             "--storage-directory", beta_dir], timeout=45)
        m = re.search(key + r":\s*(\d+)", out)
        return int(m.group(1)) if m else None

    def _beta_commissioned(self):
        return self._beta_read_int("commissioned-fabrics", "CommissionedFabrics")

    def _effective_capacity(self):
        if getattr(self, "_cached_capacity", None):
            return self._cached_capacity
        sup = self._beta_read_int("supported-fabrics", "SupportedFabrics") or 7
        self._cached_capacity = max(1, sup - _FABRIC_HEADROOM)
        return self._cached_capacity

    def _oneshot(self, args, timeout: float = 120) -> str:
        try:
            r = subprocess.run([self.store.chip_tool, *args],
                               capture_output=True, text=True, timeout=timeout)
            return (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired:
            return "TIMEOUT"
        except Exception as e:
            return f"ERROR {e}"

    def _beta_window_open(self, tries: int = 6, delay: float = 2.5) -> bool:
        beta_dir = os.environ.get("BETA_DIR", "/tmp/openwindow_tapo")
        for _ in range(tries):
            try:
                r = subprocess.run(
                    [self.store.chip_tool, "administratorcommissioning", "read",
                     "window-status", "1", "0", "--commissioner-name", "beta",
                     "--storage-directory", beta_dir],
                    capture_output=True, text=True, timeout=45)
                m = re.search(r"WindowStatus:\s*(\d+)", r.stdout + r.stderr)
                if m and int(m.group(1)) != 0:
                    return True
            except Exception:
                pass
            time.sleep(delay)
        return False

    def _add_fabric_batch_size(self) -> int:
        if _BATCH_SIZE_ENV:
            return _BATCH_SIZE_ENV
        if getattr(self, "_cached_batch", None):
            return self._cached_batch
        beta_dir = os.environ.get("BETA_DIR", "/tmp/openwindow_tapo")
        try:
            vals = {}
            for attr, key in (("supported-fabrics", "SupportedFabrics"),
                              ("commissioned-fabrics", "CommissionedFabrics")):
                r = subprocess.run(
                    [self.store.chip_tool, "operationalcredentials", "read", attr, "1", "0",
                     "--commissioner-name", "beta", "--storage-directory", beta_dir],
                    capture_output=True, text=True, timeout=45)
                m = re.search(rf"{key}:\s*(\d+)", r.stdout + r.stderr)
                if not m:
                    raise ValueError(attr)
                vals[key] = int(m.group(1))
            cap  = max(1, vals["SupportedFabrics"] - _FABRIC_HEADROOM)
            free = max(0, cap - vals["CommissionedFabrics"])
            batch = max(1, free // 2 + 1)
            logger.info("CASE_ADD_FABRIC: supported=%d commissioned=%d free=%d -> batch=%d (cached)",
                        vals["SupportedFabrics"], vals["CommissionedFabrics"], free, batch)
            self._cached_batch = batch
            return batch
        except Exception as e:
            logger.warning("CASE_ADD_FABRIC: capacity read failed (%s) -- batch=%d",
                           e, _BATCH_SIZE_FALLBACK)
            return _BATCH_SIZE_FALLBACK

    def _case_add_fabric(self) -> CaseOutputSymbol:
        s = self.store
        added_this_call = 0
        batch_size = self._add_fabric_batch_size()

        for _ in range(batch_size):
            if not self._fabric_pool:
                logger.warning("CASE_ADD_FABRIC: commissioner identity pool exhausted "
                               "(added %d this call)", added_this_call)
                break

            identity = self._fabric_pool.pop(0)
            node_id  = self._next_fabric_node_id
            self._next_fabric_node_id += 1

            window_cmd = f"pairing open-commissioning-window {s.node_id} 0 300 1000 3840"
            code_cmd   = (f"pairing already-discovered {node_id} {s.pin} {s.ip} {s.port} "
                          f"--commissioner-name {identity} "
                          f"--bypass-attestation-verifier true")

            if self._beta_window_open(tries=1, delay=0):
                out_window = "window already open (reused, no pairing op issued)"
                logger.info("CASE_ADD_FABRIC: window already open -- reusing "
                            "(no interactive pairing op)")
            else:
                out_window = _send_until_any(
                    self.base, window_cmd, _WINDOW_MARKERS, timeout=60)
            logger.info("CASE_ADD_FABRIC[win] identity=%s node=%d (%d chars) tail: %s",
                        identity, node_id, len(out_window or ""),
                        (out_window or "")[-400:].replace("\n", " | "))

            busy_s = _busy_wait_seconds(out_window)
            if busy_s is not None:
                self._fabric_pool.insert(0, identity)
                self._next_fabric_node_id -= 1
                logger.debug("CASE_ADD_FABRIC: responder busy at window-open "
                            "(advertised wait %.1fs) -- refusing immediately, "
                            "handshake preserved; added %d earlier this call",
                            busy_s, added_this_call)
                if added_this_call > 0:
                    return CaseOutputSymbol.CASE_FABRIC_ADDED
                return CaseOutputSymbol.CASE_ESTABLISHMENT_BUSY

            commissioned = self._beta_commissioned()
            if commissioned is not None and commissioned >= self._effective_capacity():
                logger.info("CASE_ADD_FABRIC: commissioned=%d >= capacity=%d "
                            "(supported-%d headroom) -> TABLE_FULL (harness-imposed, "
                            "added %d this call)", commissioned, self._effective_capacity(),
                            _FABRIC_HEADROOM, added_this_call)
                self._fabric_pool.insert(0, identity)
                self._next_fabric_node_id -= 1
                return CaseOutputSymbol.CASE_FABRIC_TABLE_FULL

            if not self._beta_window_open():
                logger.warning("CASE_ADD_FABRIC: no window open after open-command "
                               "(added %d this call) -- stopping batch", added_this_call)
                self._fabric_pool.insert(0, identity)
                self._next_fabric_node_id -= 1
                if added_this_call > 0:
                    return CaseOutputSymbol.CASE_FABRIC_ADDED
                return CaseOutputSymbol.SESSION_ERROR

            time.sleep(1.0)
            out_commission = self._oneshot(
                ["pairing", "already-discovered", str(node_id), str(s.pin), s.ip, str(s.port),
                 "--commissioner-name", identity,
                 "--bypass-attestation-verifier", "true"], timeout=120)

            busy_s = _busy_wait_seconds(out_window + out_commission)
            if busy_s is not None:
                self._fabric_pool.insert(0, identity)
                self._next_fabric_node_id -= 1
                logger.debug("CASE_ADD_FABRIC: responder busy (advertised wait %.1fs) -- "
                            "refusing without waiting, handshake preserved; "
                            "added %d earlier this call", busy_s, added_this_call)
                if added_this_call > 0:
                    return CaseOutputSymbol.CASE_FABRIC_ADDED
                return CaseOutputSymbol.CASE_ESTABLISHMENT_BUSY

            result = _classify_fabric_add(out_window + out_commission)

            if result == "SESSION_ERROR":
                logger.warning("CASE_ADD_FABRIC: ambiguous result for identity=%s node=%d, "
                               "retrying pairing code once before giving up", identity, node_id)
                out_commission_retry = _send_until_any(self.base, code_cmd)
                result = _classify_fabric_add(out_window + out_commission_retry)
                out_commission = out_commission + "\n--- retry ---\n" + out_commission_retry

            logger.info("CASE_ADD_FABRIC: identity=%-6s node=%-3d -> %s (%.0f chars win / "
                        "%.0f chars comm)", identity, node_id, result,
                        len(out_window or ""), len(out_commission or ""))
            logger.info("  window tail : %s", (out_window or "")[-200:].replace("\n", " | "))
            logger.info("  commiss tail: %s", (out_commission or "")[-300:].replace("\n", " | "))

            if result == "ADDED":
                added_this_call += 1
                continue

            logger.debug("CASE_ADD_FABRIC: non-ADDED result=%s at identity=%s node=%d "
                           "(added %d earlier this call)\n--- window output ---\n%s\n"
                           "--- commission output ---\n%s",
                           result, identity, node_id, added_this_call, out_window, out_commission)

            if result == "TABLE_FULL":
                return CaseOutputSymbol.CASE_FABRIC_TABLE_FULL
            return CaseOutputSymbol.SESSION_ERROR

        return CaseOutputSymbol.CASE_FABRIC_ADDED

    def _case_counter_ins(self) -> CaseOutputSymbol:
        s = self.store

        if not (s.poison_secret_hex and s.poison_salt_hex and s.poison_psid_hex):
            logger.debug("CASE_COUNTER_INS: no key material stashed -- "
                           "CASE_SEND_SIGMA3 must run first (and succeed) in this query")
            return CaseOutputSymbol.SESSION_ERROR

        _forge_and_send_counter_ins(
            s.poison_secret_hex, s.poison_salt_hex, s.poison_psid_hex, s.ip)

        out = _send_until_pattern(
            self.base,
            f"onoff toggle {s.node_id} 1",
            list(_COUNTER_INS_BLOCKED_PATTERNS) + [_COUNTER_INS_SUCCESS_PATTERN],
            timeout=200
        )
        blocked = any(re.search(p, out, re.IGNORECASE) for p in _COUNTER_INS_BLOCKED_PATTERNS)
        success = bool(re.search(_COUNTER_INS_SUCCESS_PATTERN, out, re.IGNORECASE))

        if blocked and not success:
            return CaseOutputSymbol.COUNTER_ACKED
        if success and not blocked:
            return CaseOutputSymbol.COUNTER_NOT_ACKED
        return CaseOutputSymbol.SESSION_ERROR
