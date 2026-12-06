import os
import time
import re
import threading
from learner.alphabet import InputSymbol, OutputSymbol
from mapper.parameter_store import ParameterStore, ATTESTATION_NONCE, CSR_NONCE, IPK_HEX, CSR_BIN
from mapper.context_manager import ContextManager

import logging
logger = logging.getLogger(__name__)

FAILSAFE_SECS = int(os.environ.get("FAILSAFE_SECS", "300"))

ANSI_ESCAPE = re.compile(r'\x1b\[[0-9;]*[mJKHF]|\x1b\[[\d;]*[A-Za-z]|\x1b\[\?[\d;]*[hl]')

DEFAULT_WAIT  = 5
FAILSAFE_WAIT = 100

NOC_STATUS_NAMES = {
    0x00: "kOk",              0x01: "kInvalidPublicKey", 0x02: "kInvalidNodeOpId",
    0x03: "kInvalidNOC",      0x04: "kMissingCsr",       0x05: "kTableFull",
    0x06: "kInvalidAdminSubject", 0x09: "kFabricConflict",
    0x0A: "kLabelConflict",   0x0B: "kInvalidFabricIndex",
}

_NOC_STATUS_RE = re.compile(r"nocresponse\s+statuscode\s*[=:]\s*(\d+)", re.I)
_TOO_STATUS_RE = re.compile(r"statuscode:\s*(\d+)", re.I)
_IM_STATUS_RE  = re.compile(r"status\s*=\s*(0x[0-9a-fA-F]+)\s*\(([A-Z_]+)\)")
_PASE_MESSAGE_ID = re.compile(r'\[e:([^\s]+) s:(\d+) m:(\d+)')
_PASE_SEND_COMMANDS = {
    ('pase', 'use-pbkdf-request'): ('pbkdfparamrequest', 'received pbkdf param response'),
    ('pase', 'malformed-pbkdf-zerorandom'): ('pbkdfparamrequest', 'received pbkdf param response'),
    ('pase', 'use-pake1'): ('pase_pake1', 'received spake2p msg2'),
    ('pase', 'malformed-pake1-duptag'): ('pase_pake1', 'received spake2p msg2'),
}


def pase_sent_successfully(raw: str, message_type: str) -> bool:
    notices = {
        'pbkdfparamrequest': ('sent pbkdf param request', 'pbkdfparamrequest sent!'),
        'pase_pake1': ('sent spake2p msg1', 'pake1 sent!'),
    }[message_type]
    prepared = set()
    for line in raw.lower().splitlines():
        if ('[sc]' in line or '[too]' in line) and any(notice in line for notice in notices):
            return True
        identity = _PASE_MESSAGE_ID.search(line)
        if not identity or '[em]' not in line:
            continue
        key = identity.groups()
        if 'msg tx ' in line and f'(securechannel:{message_type})' in line:
            prepared.add(key)
        elif key in prepared and 'msg retransmission ' in line and ' scheduled for ' in line:
            return True
    return False


def rejection_symbol(status):
    if status is None or status.endswith("(kOk)") or status.endswith("(SUCCESS)"):
        return None
    return OutputSymbol.COMM_REJECTED


def parse_device_status(text: str):
    if not text:
        return None
    for rx in (_NOC_STATUS_RE, _TOO_STATUS_RE):
        hits = rx.findall(text)
        if hits:
            code = int(hits[-1])
            return f"NOC:0x{code:02X}({NOC_STATUS_NAMES.get(code, 'unknown')})"
    hits = _IM_STATUS_RE.findall(text)
    if hits:
        code, name = hits[-1]
        return f"IM:{code.lower()}({name})"
    return None


class HarnessError(RuntimeError):
    pass


class Mapper:
    def __init__(self, store: ParameterStore, interactive_proc, context_manager: ContextManager):
        self.store   = store
        self.proc    = interactive_proc
        self.context = context_manager
        self.last_status = None
        self.last_sent   = False
        self._pase_phase = False
        self._buf_lock = threading.Lock()
        self._buffer   = []
        self._reader   = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self):
        try:
            for raw in self.proc.stdout:
                clean = ANSI_ESCAPE.sub('', raw).rstrip()
                if clean:
                    with self._buf_lock:
                        self._buffer.append(clean)
        except OSError:
            pass

    def _send(self, cmd: str, wait: float = DEFAULT_WAIT,
              wait_for: str = None, wait_for_timeout: float = 30) -> str:
        pase_spec = (
            _PASE_SEND_COMMANDS.get(tuple(cmd.split()[:2]))
            if self._pase_phase else None
        )
        if pase_spec:
            wait_for = pase_spec[1]
        logger.info("→ send: %s", cmd)
        with self._buf_lock:
            self._buffer.clear()
        try:
            self.proc.stdin.write(cmd + "\n")
            self.proc.stdin.flush()
            self.last_sent = True
        except (BrokenPipeError, OSError, ValueError) as e:
            raise HarnessError(f"chip-tool write failed for {cmd!r}: {e}") from e
        if wait_for:
            deadline = time.time() + wait_for_timeout
            while time.time() < deadline:
                time.sleep(0.2)
                with self._buf_lock:
                    joined = "\n".join(self._buffer)
                low = joined.lower()
                if wait_for.lower() in low:
                    break
                if "run command failure" in low:
                    break
                rc = self._exit_code()
                if rc is not None:
                    raise HarnessError(
                        f"chip-tool exited (rc={rc}) while waiting for "
                        f"{wait_for!r} after {cmd!r}")
            with self._buf_lock:
                output = self._capture("\n".join(self._buffer))
            if pase_spec and pase_sent_successfully(output, pase_spec[0]):
                time.sleep(3)
                with self._buf_lock:
                    output = self._capture("\n".join(self._buffer))
                rc = self._exit_code()
                if rc is not None:
                    raise HarnessError(
                        f"chip-tool exited (rc={rc}) after {cmd!r}")
            return output
        time.sleep(wait)
        rc = self._exit_code()
        if rc is not None:
            raise HarnessError(f"chip-tool exited (rc={rc}) during {cmd!r}")
        with self._buf_lock:
            return self._capture("\n".join(self._buffer))

    def _capture(self, text: str) -> str:
        self.last_status = parse_device_status(text)
        return text

    def _exit_code(self):
        poll = getattr(self.proc, "poll", None)
        return poll() if callable(poll) else None

    def _ok(self, output: str) -> bool:
        low = output.lower()
        has_error = any(k in low for k in [
            "chip error", "general error", "im error",
            "run command failure",
            "failed to send",
            "invalid argument",
        ])
        has_success = any(k in low for k in [
            "no session to clear",
            "session created and stored",
            "sent pbkdf param request",
            "received pbkdf param response",
            "pbkdfparamrequest sent",
            "pake1 sent",
            "will not auto-send",
            "sent spake2p msg1",
            "received spake2p msg2",
            "pase session established",
            "session established successfully",
            "arm fail safe response",
            "armfailsaferesponse",
            "attestationresponse",
            "opcsr",
            "certificatechain",
            "csrresponse received",
            "addtrustedrootcertificate sent!",
            "addtrustedrootcertificate succeeded!",
            "addnoc sent!",
            "addnoc successful!",
            "sigma messages will not auto-send",
            "case session created and stored",
            "sigma1 sent!",
            "sigma3 sent!",
            "case session established!",
            "secure operational session is now active",
        ])
        return has_success and not has_error

    def execute(self, symbol: InputSymbol) -> OutputSymbol:
        self.last_status = None
        self.last_sent   = False
        if not self.context.is_allowed(symbol):
            return OutputSymbol.INVALID_STATE
        handlers = {
            InputSymbol.PASE_START:                  self._pase_start,
            InputSymbol.PASE_PBKDF_REQUEST:          self._pase_pbkdf,
            InputSymbol.PASE_PAKE1:                  self._pase_pake1,
            InputSymbol.PASE_PAKE3:                  self._pase_pake3,
            InputSymbol.COMM_ARM_FAILSAFE:           self._comm_arm_failsafe,
            InputSymbol.COMM_ATTESTATION_REQUEST:    self._comm_attestation,
            InputSymbol.COMM_CERT_CHAIN_REQUEST_DAC: self._comm_cert_dac,
            InputSymbol.COMM_CERT_CHAIN_REQUEST_PAI: self._comm_cert_pai,
            InputSymbol.COMM_CSR_REQUEST:            self._comm_csr,
            InputSymbol.COMM_ADD_TRUSTED_ROOT_CERT:  self._comm_add_root,
            InputSymbol.COMM_ADD_NOC:                self._comm_add_noc,
            InputSymbol.COMM_WRITE_ACL_SELF:         self._comm_write_acl_self,
            InputSymbol.CASE_START_SESSION:          self._case_start_session,
            InputSymbol.CASE_SEND_SIGMA1:            self._case_send_sigma1,
            InputSymbol.CASE_SEND_SIGMA3:            self._case_send_sigma3,
            InputSymbol.CASE_SEND_COMMISSIONING_COMPLETE: self._case_send_commissioning_complete,
            InputSymbol.PROBE_PASE_AFTER_COMMISSION: self._probe_pase_after_commission,
            InputSymbol.PROBE_COMM_BEFORE_PASE:      self._probe_comm_before_pase,
            InputSymbol.PROBE_NOC_WITHOUT_CSR:       self._probe_noc_without_csr,
            InputSymbol.PROBE_CSR_TWICE:             self._probe_csr_twice,
        }
        try:
            output = handlers[symbol]()
        except HarnessError:
            raise
        except Exception:
            logger.exception("exception in handler for %s", symbol)
            output = OutputSymbol.SESSION_ERROR
        self.context.update(symbol, output)
        return output

    def _pase_start(self) -> OutputSymbol:
        s = self.store
        self._send(f"pase clear-session {s.node_id} {s.pin} {s.ip} {s.port}",
                    wait_for="session", wait_for_timeout=10)
        out = self._send(f"pase start-session {s.node_id} {s.pin} {s.ip} {s.port}",
                          wait_for="session created and stored", wait_for_timeout=15)
        if self._ok(out):
            return OutputSymbol.PASE_SESSION_STARTED
        return OutputSymbol.AUTH_FAILED

    def _pase_pbkdf(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase use-pbkdf-request {s.node_id} {s.pin} {s.ip} {s.port}",
            wait_for="received pbkdf param response",
            wait_for_timeout=30
        )
        if self._ok(out):
            return OutputSymbol.PASE_PBKDF_SENT
        return OutputSymbol.SESSION_ERROR

    def _pake1_response_ok(self, output: str) -> bool:
        return "received spake2p msg2" in output.lower() and self._ok(output)

    def _pase_pake1(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase use-pake1 {s.node_id} {s.pin} {s.ip} {s.port}",
            wait_for="received spake2p msg2",
            wait_for_timeout=30
        )
        if self._pake1_response_ok(out):
            return OutputSymbol.PASE_PAKE1_SENT
        return OutputSymbol.SESSION_ERROR

    def _pase_pake3(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase use-pake3 {s.node_id} {s.pin} {s.ip} {s.port}",
            wait_for="pase session established",
            wait_for_timeout=30
        )
        low = out.lower()
        if "pase session established" in low or "session established successfully" in low:
            return OutputSymbol.PASE_COMPLETE
        return OutputSymbol.SESSION_ERROR

    def _comm_arm_failsafe(self) -> OutputSymbol:
        return self._arm_failsafe_timer(FAILSAFE_SECS)

    def _arm_failsafe_timer(self, secs) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase send-arm-failsafe {s.node_id} {s.pin} {s.ip} {s.port} {secs} 0",
            wait_for="armfailsaferesponse",
            wait_for_timeout=120
        )


        m = re.search(r"errorCode:\s*(\d+)", out, re.I)
        if m:
            return OutputSymbol.COMM_FAILSAFE_ARMED if int(m.group(1)) == 0 else OutputSymbol.COMM_REJECTED
        return OutputSymbol.SESSION_ERROR

    def _comm_attestation(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase send-attestation-request {s.node_id} {s.pin} {s.ip} {s.port} hex:{ATTESTATION_NONCE}",
            wait_for="attestationresponse",
            wait_for_timeout=30
        )
        if self._ok(out):
            return OutputSymbol.COMM_ATTESTATION_SENT
        return rejection_symbol(self.last_status) or OutputSymbol.SESSION_ERROR

    def _comm_cert_dac(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase send-certificate-chain-request {s.node_id} {s.pin} {s.ip} {s.port} 1",
            wait_for="certificatechain",
            wait_for_timeout=30
        )
        if self._ok(out):
            return OutputSymbol.COMM_CERT_DAC_RECEIVED
        return rejection_symbol(self.last_status) or OutputSymbol.SESSION_ERROR

    def _comm_cert_pai(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase send-certificate-chain-request {s.node_id} {s.pin} {s.ip} {s.port} 2",
            wait_for="certificatechain",
            wait_for_timeout=30
        )
        if self._ok(out):
            return OutputSymbol.COMM_CERT_PAI_RECEIVED
        return rejection_symbol(self.last_status) or OutputSymbol.SESSION_ERROR

    def _clear_noc_state(self):
        s = self.store
        s.noc_hex = None
        s.icac_hex = None
        s.rcac_hex = None
        s.csr_done = False
        s.root_installed = False

    CSR_WAIT = 10

    def _comm_csr(self) -> OutputSymbol:
        self._send_csr_request(f"hex:{CSR_NONCE}")
        return self._finish_csr(OutputSymbol.COMM_CSR_RECEIVED)

    def _send_csr_request(self, nonce_arg: str):
        s = self.store
        if os.path.exists(CSR_BIN):
            os.remove(CSR_BIN)
        self._send(
            f"pase send-csr-request {s.node_id} {s.pin} {s.ip} {s.port} {nonce_arg}",
            wait_for="csrresponse",
            wait_for_timeout=30,
        )

    def _finish_csr(self, success: OutputSymbol) -> OutputSymbol:
        rejected = rejection_symbol(self.last_status)
        if rejected is not None:
            return rejected
        deadline = time.time() + self.CSR_WAIT
        while time.time() < deadline:
            if os.path.exists(CSR_BIN) and os.path.getsize(CSR_BIN) > 0:
                break
            time.sleep(0.2)
        else:
            logger.warning("_finish_csr: no device status and no %s -- harness failure",
                           CSR_BIN)
            self._clear_noc_state()
            return OutputSymbol.SESSION_ERROR
        if not self.store.generate_certs():
            self._clear_noc_state()
            return OutputSymbol.SESSION_ERROR
        self.store.csr_done = True
        return success

    def _comm_add_root(self) -> OutputSymbol:
        if not self.store.rcac_hex:
            return OutputSymbol.SESSION_ERROR
        s = self.store
        out = self._send(
            f"pase send-add-trusted-root-cert {s.node_id} {s.pin} {s.ip} {s.port} hex:{s.rcac_hex}",
            wait_for="addtrustedrootcertificate succeeded",
            wait_for_timeout=30
        )
        if self._ok(out):
            self.store.root_installed = True
            return OutputSymbol.COMM_ROOT_CERT_INSTALLED
        self.store.root_installed = False
        return rejection_symbol(self.last_status) or OutputSymbol.SESSION_ERROR

    def _comm_add_noc(self) -> OutputSymbol:
        if not self.store.noc_hex or not self.store.icac_hex:
            return OutputSymbol.SESSION_ERROR
        s = self.store
        self._send(
            f"pase send-add-noc {s.node_id} {s.pin} {s.ip} {s.port} "
            f"hex:{s.noc_hex} hex:{IPK_HEX} {s.fabric_id} {s.vendor_id} "
            f"--icac-value hex:{s.icac_hex}",
            wait_for="nocresponse",
            wait_for_timeout=30
        )
        return self._classify_noc(OutputSymbol.COMM_NOC_INSTALLED)

    def _classify_noc(self, success: OutputSymbol) -> OutputSymbol:
        status = self.last_status
        if status is None:
            return OutputSymbol.SESSION_ERROR
        return rejection_symbol(status) or success

    def _comm_write_acl_self(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase send-write-acl {s.node_id} {s.pin} {s.ip} {s.port} 112233 0",
            wait_for="acl write status",
            wait_for_timeout=15
        )
        if self._ok_acl(out):
            return OutputSymbol.COMM_ACL_WRITTEN
        return OutputSymbol.SESSION_ERROR

    def _ok_acl(self, output: str) -> bool:
        return "acl write status=0x00" in output.lower()

    def _case_start_session(self) -> OutputSymbol:
        s = self.store
        self._send(f"case clear-session {s.node_id} {s.ip} {s.port}", wait=3)
        out = self._send(
            f"case start-session {s.node_id} {s.ip} {s.port}",
            wait_for="case session created and stored",
            wait_for_timeout=30
        )
        if self._ok(out):
            return OutputSymbol.CASE_SESSION_STARTED
        return OutputSymbol.INVALID_STATE

    _CASE_HANDSHAKE_TIMEOUT = 8


    def _case_send_sigma1(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"case send-sigma1 {s.node_id} {s.ip} {s.port}",
            wait_for="received sigma2 msg",
            wait_for_timeout=self._CASE_HANDSHAKE_TIMEOUT
        )
        if "received sigma2 msg" in out.lower():
            return OutputSymbol.CASE_SIGMA1_SENT
        return OutputSymbol.SESSION_ERROR

    def _case_send_sigma3(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"case send-sigma3 {s.node_id} {s.ip} {s.port}",
            wait_for="case session established!",
            wait_for_timeout=self._CASE_HANDSHAKE_TIMEOUT
        )

        import re
        secret_m = re.search(r"RESEARCH_SharedSecret:\s*([0-9A-Fa-f]+)\s+len=", out)
        salt_m   = re.search(r"RESEARCH_Salt:\s*([0-9A-Fa-f]+)\s+len=", out)
        psid_m   = re.search(r"PSID:(\d+)!", out)
        lsid_m   = re.search(r"LSID:(\d+)", out)
        if secret_m and salt_m and psid_m:
            s.poison_secret_hex = secret_m.group(1)
            s.poison_salt_hex   = salt_m.group(1)
            s.poison_psid_hex   = f"{int(psid_m.group(1)):04x}"
            s.poison_lsid_hex   = f"{int(lsid_m.group(1)):04x}" if lsid_m else None
            logger.info("_case_send_sigma3: stashed PSID=0x%s LSID=%s",
                       s.poison_psid_hex, s.poison_lsid_hex)
        else:
            logger.debug("_case_send_sigma3: no key material in this Sigma3's output "
                           "(keeping any previously stashed material -- an earlier "
                           "successful Sigma3 in this query may still be valid)")

        if secret_m and salt_m and psid_m:
            return OutputSymbol.CASE_ESTABLISHED
        return OutputSymbol.SESSION_ERROR

    def _case_send_commissioning_complete(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"case send-commissioning-complete {s.node_id} {s.ip} {s.port}",
            wait_for="commissioningcomplete status",
            wait_for_timeout=40
        )
        if "commissioningcomplete status=0x00" in out.lower():
            return OutputSymbol.CASE_COMMISSIONING_COMPLETE
        return OutputSymbol.SESSION_ERROR

    def _probe_pase_after_commission(self) -> OutputSymbol:
        s = self.store
        out = self._send(f"pase start-session {s.node_id} {s.pin} {s.ip} {s.port}", wait=5)
        if self._ok(out):
            return OutputSymbol.UNEXPECTED_SUCCESS
        return OutputSymbol.OUT_OF_ORDER_REJECTED

    def _probe_comm_before_pase(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase send-arm-failsafe {s.node_id} {s.pin} {s.ip} {s.port} {FAILSAFE_SECS} 0",
            wait=FAILSAFE_WAIT
        )
        if self._ok(out):
            return OutputSymbol.UNEXPECTED_SUCCESS
        return OutputSymbol.OUT_OF_ORDER_REJECTED

    def _probe_noc_without_csr(self) -> OutputSymbol:
        s = self.store
        dummy = "aa" * 100
        out = self._send(
            f"pase send-add-noc {s.node_id} {s.pin} {s.ip} {s.port} "
            f"hex:{dummy} hex:{IPK_HEX} {s.fabric_id} {s.vendor_id}",
            wait=10
        )
        if self._ok(out):
            return OutputSymbol.UNEXPECTED_SUCCESS
        return OutputSymbol.OUT_OF_ORDER_REJECTED

    def _probe_csr_twice(self) -> OutputSymbol:
        s = self.store
        out = self._send(
            f"pase send-csr-request {s.node_id} {s.pin} {s.ip} {s.port} hex:{CSR_NONCE}",
            wait=10
        )
        if self._ok(out):
            return OutputSymbol.UNEXPECTED_SUCCESS
        return OutputSymbol.OUT_OF_ORDER_REJECTED
