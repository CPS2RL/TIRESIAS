import logging
import atexit
import os
import re
import subprocess
import socket
import struct
import threading
import time

import pexpect

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from mapper.mapper import Mapper, HarnessError
from mapper.parameter_store import ParameterStore
from learner.alphabet import OutputSymbol
from CASE.alphabet import CaseInputSymbol, CaseOutputSymbol

logger = logging.getLogger(__name__)

class BetaReadBusy(Exception):
    def __init__(self, attribute, raw):
        super().__init__('beta_attribute_busy:' + attribute)
        self.attribute, self.raw = attribute, raw


def parse_attribute(raw, key):

    values = re.findall(r'\b' + re.escape(key) + r':\s*(\d+)\b', raw)
    if values:
        value = int(values[-1])
        if ((key == 'WindowStatus' and value not in (0, 1, 2))
                or (key == 'SupportedFabrics' and value < 1)):
            raise HarnessError('invalid_beta_attribute:' + key)
        return value
    if re.search(r'received busy status report|CHIP Error\s+0x000000db\b', raw, re.I):
        raise BetaReadBusy(key, raw)
    raise HarnessError('beta_attribute_unavailable:' + key)


def beta_session_unavailable(raw):
    return bool(re.search(
        r'CHIP Error 0x00000032\b|CHIP_ERROR_TIMEOUT|'
        r'Time out! failed to receive|session not found|'
        r'no operational session|secure session.*(?:expired|defunct)', raw, re.I))


_BETA_ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
_BETA_PROMPT = re.compile(r'(?:^|[\r\n])(?:\x1b\[[0-?]*[ -/]*[@-~])*>>> ')
_beta_window_lock = threading.Lock()
_beta_window_client = None
_beta_window_key = None


class PersistentBetaWindow:
    def __init__(self, chip_tool, storage, name):
        self.proc = None
        try:
            self.proc = pexpect.spawn(
                chip_tool,
                ['interactive', 'start', '--storage-directory', storage,
                 '--commissioner-name', name, '--advertise-operational', '0'],
                encoding='utf-8', codec_errors='replace', timeout=45, echo=False)
            self.proc.delaybeforesend = 0
            self.proc.expect(_BETA_PROMPT)
        except BaseException:
            self.close()
            raise
        self.name = name

    def command(self, words):
        args = [*words, '--commissioner-name', self.name]
        if any(re.search(r'\s', word) for word in args):
            raise HarnessError('whitespace_in_beta_command_token')
        command = ' '.join(args)
        self.proc.sendline(command)
        self.proc.expect_exact('Command: ' + command)
        self.proc.expect(_BETA_PROMPT)
        raw = _BETA_ANSI.sub('', self.proc.before)
        success = 'Successfully opened pairing window on the device' in raw
        return raw, 0 if success else 1

    def close(self):
        if self.proc is None:
            return
        try:
            if self.proc.isalive():
                self.proc.sendline('quit')
                self.proc.expect(pexpect.EOF, timeout=5)
        except (pexpect.ExceptionPexpect, OSError):
            pass
        finally:
            self.proc.close(force=True)
            self.proc = None


def _close_beta_window():
    global _beta_window_client, _beta_window_key
    if _beta_window_client is not None:
        _beta_window_client.close()
    _beta_window_client = None
    _beta_window_key = None


atexit.register(_close_beta_window)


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
        self._added_this_call = 0
        self._pending_fabric_identity = None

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
        except BetaReadBusy as exc:
            if self._pending_fabric_identity is not None:
                self._fabric_pool.insert(0, self._pending_fabric_identity)
                self._next_fabric_node_id -= 1
                self._pending_fabric_identity = None
            out = (CaseOutputSymbol.CASE_FABRIC_ADDED if self._added_this_call
                   else CaseOutputSymbol.CASE_ESTABLISHMENT_BUSY)
            logger.info("CASE_ADD_FABRIC: peer Busy reading %s -> %s", exc.attribute, out.name)
        except HarnessError:
            raise
        except Exception:
            logger.exception("exception in CASE handler for %s", symbol)
            return CaseOutputSymbol.SESSION_ERROR

        if isinstance(out, CaseOutputSymbol):
            return out
        return _TRANSLATE.get(out, CaseOutputSymbol.SESSION_ERROR)

    def _read_beta_attribute(self, args, key):
        beta_dir = os.environ.get("BETA_DIR", "/tmp/openwindow_tapo")
        raw = self._oneshot([*args, "1", "0", "--commissioner-name",
                             os.environ.get("BETA_NAME", "beta"),
                             "--storage-directory", beta_dir], timeout=45)
        event = {"attribute": key, "device_reported_busy": False}
        try:
            value = parse_attribute(raw, key)
        except BetaReadBusy:
            event.update(status="busy", device_reported_busy=True)
            raise
        except HarnessError:
            event.update(status="unavailable")
            raise
        else:
            event.update(status="value", value=value)
            return value
        finally:
            callback = getattr(self.base, "record_case_aux_read", None)
            if callback:
                callback(event, raw)

    def _beta_read_int(self, attr, key):
        return self._read_beta_attribute(["operationalcredentials", "read", attr], key)

    def _beta_commissioned(self):
        return self._beta_read_int("commissioned-fabrics", "CommissionedFabrics")

    def _effective_capacity(self):
        if getattr(self, "_cached_capacity", None):
            return self._cached_capacity
        sup = self._beta_read_int("supported-fabrics", "SupportedFabrics")
        self._cached_capacity = max(1, sup - _FABRIC_HEADROOM)
        return self._cached_capacity

    def _oneshot(self, args, timeout: float = 120) -> str:
        try:
            storage_dir = getattr(self.store, "storage_dir", None)
            if storage_dir and "--storage-directory" not in args:
                args = [*args, "--storage-directory", storage_dir]
            r = subprocess.run([self.store.chip_tool, *args],
                               capture_output=True, text=True, timeout=timeout)
            return (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired as exc:
            def captured(value):
                return value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
            return captured(exc.stdout) + captured(exc.stderr) + "\nTIMEOUT"
        except Exception as e:
            return f"ERROR {e}"

    def _beta_window_open(self, tries: int = 6, delay: float = 2.5) -> bool:
        if tries < 1:
            raise HarnessError("window_read_requires_an_attempt")
        for _ in range(tries):
            value = self._read_beta_attribute(
                ["administratorcommissioning", "read", "window-status"], "WindowStatus")
            if value != 0:
                return True


            time.sleep(delay)
        return False

    def _add_fabric_batch_size(self) -> int:
        if _BATCH_SIZE_ENV:
            return _BATCH_SIZE_ENV
        if getattr(self, "_cached_batch", None):
            return self._cached_batch
        supported = self._beta_read_int("supported-fabrics", "SupportedFabrics")
        commissioned = self._beta_read_int("commissioned-fabrics", "CommissionedFabrics")
        cap = max(1, supported - _FABRIC_HEADROOM)
        free = max(0, cap - commissioned)
        batch = max(1, free // 2 + 1)
        logger.info("CASE_ADD_FABRIC: supported=%d commissioned=%d free=%d -> batch=%d (cached)",
                    supported, commissioned, free, batch)
        self._cached_batch = batch
        return batch

    def _open_add_fabric_window(self, command):
        callback = getattr(self.base, 'open_add_fabric_window', None)
        if callback is not None:
            return callback(command)
        words = command.split()
        if words[:2] != ['pairing', 'open-commissioning-window']:
            raise HarnessError('invalid_addfabric_window_command')
        beta_dir = os.environ.get('BETA_DIR', '/tmp/openwindow_tapo')
        if not beta_dir:
            raise HarnessError('BETA_DIR is required for isolated AddFabric window opening')
        name = os.environ.get('BETA_NAME', 'beta')
        key = (self.store.chip_tool, beta_dir, name)
        global _beta_window_client, _beta_window_key
        with _beta_window_lock:
            if _beta_window_key != key:
                _close_beta_window()
            for attempt in range(2):
                try:
                    if _beta_window_client is None:
                        _beta_window_client = PersistentBetaWindow(*key)
                        _beta_window_key = key
                    raw, code = _beta_window_client.command(words)
                except (pexpect.TIMEOUT, pexpect.EOF, OSError) as exc:
                    _close_beta_window()
                    if attempt == 0:
                        continue
                    raise HarnessError('beta_transport_failed_after_reconnect') from exc
                except Exception as exc:
                    _close_beta_window()
                    if isinstance(exc, HarnessError):
                        raise
                    raise HarnessError('beta_transport_failed') from exc
                if code and beta_session_unavailable(raw):
                    _close_beta_window()
                    if attempt == 0:
                        continue
                    raise HarnessError('beta_transport_failed_after_reconnect')
                return raw
        raise AssertionError('unreachable')

    def _case_add_fabric(self) -> CaseOutputSymbol:
        s = self.store
        added_this_call = 0
        self._added_this_call = 0
        self._pending_fabric_identity = None
        batch_size = self._add_fabric_batch_size()

        for _ in range(batch_size):
            if not self._fabric_pool:
                logger.warning("CASE_ADD_FABRIC: commissioner identity pool exhausted "
                               "(added %d this call)", added_this_call)
                break

            identity = self._fabric_pool.pop(0)
            node_id  = self._next_fabric_node_id
            self._next_fabric_node_id += 1
            self._pending_fabric_identity = identity

            window_cmd = f"pairing open-commissioning-window {s.node_id} 0 300 1000 3840"
            code_cmd   = (f"pairing already-discovered {node_id} {s.pin} {s.ip} {s.port} "
                          f"--commissioner-name {identity} "
                          f"--bypass-attestation-verifier true")

            if self._beta_window_open(tries=1, delay=0):
                out_window = "window already open (reused, no pairing op issued)"
                logger.info("CASE_ADD_FABRIC: window already open -- reusing "
                            "(no interactive pairing op)")
            else:
                out_window = self._open_add_fabric_window(window_cmd)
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
                self._added_this_call = added_this_call
                self._pending_fabric_identity = None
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
