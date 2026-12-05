import logging

from mapper.mapper import Mapper, HarnessError, pase_sent_successfully
from mapper.parameter_store import ParameterStore
from learner.alphabet import OutputSymbol
from PASE.alphabet import PaseInputSymbol, PaseOutputSymbol

logger = logging.getLogger(__name__)

WRONG_PASSCODE = 80460922

_TRANSLATE = {
    OutputSymbol.PASE_SESSION_STARTED: PaseOutputSymbol.PASE_SESSION_STARTED,
    OutputSymbol.PASE_PBKDF_SENT:       PaseOutputSymbol.PASE_PBKDF_SENT,
    OutputSymbol.PASE_PAKE1_SENT:       PaseOutputSymbol.PASE_PAKE1_SENT,
    OutputSymbol.PASE_COMPLETE:         PaseOutputSymbol.PASE_COMPLETE,
    OutputSymbol.AUTH_FAILED:           PaseOutputSymbol.AUTH_FAILED,
    OutputSymbol.SESSION_ERROR:         PaseOutputSymbol.SESSION_ERROR,
    OutputSymbol.TIMEOUT:               PaseOutputSymbol.TIMEOUT,
}


class PaseMapper:
    def __init__(self, store: ParameterStore, base_mapper: Mapper):
        self.store = store
        self.base  = base_mapper

    def execute(self, symbol: PaseInputSymbol) -> PaseOutputSymbol:
        handlers = {
            PaseInputSymbol.PASE_START:             lambda: self.base._pase_start(),
            PaseInputSymbol.PASE_PBKDF_REQUEST:      lambda: self.base._pase_pbkdf(),
            PaseInputSymbol.PASE_PAKE1:              lambda: self.base._pase_pake1(),
            PaseInputSymbol.PASE_PAKE3:              lambda: self.base._pase_pake3(),
            PaseInputSymbol.PASE_PBKDF_ZERO_RANDOM:    self._pase_pbkdf_zero_random,
            PaseInputSymbol.PASE_PAKE1_DUP_TAG:        self._pase_pake1_dup_tag,
            PaseInputSymbol.PASE_PBKDF_WRONG_PASSCODE: self._pase_pbkdf_wrong_passcode,
        }
        previous_mode = self.base._pase_phase
        self.base._pase_phase = True
        try:
            out = handlers[symbol]()
        except HarnessError:
            raise
        except Exception:
            logger.exception("exception in PASE handler for %s", symbol)
            return PaseOutputSymbol.SESSION_ERROR
        finally:
            self.base._pase_phase = previous_mode

        if isinstance(out, OutputSymbol):
            return _TRANSLATE.get(out, PaseOutputSymbol.SESSION_ERROR)
        if isinstance(out, PaseOutputSymbol):
            return out
        return PaseOutputSymbol.SESSION_ERROR

    def _pase_pbkdf_zero_random(self) -> PaseOutputSymbol:

        s = self.store
        out = self.base._send(
            f"pase malformed-pbkdf-zerorandom {s.node_id} {s.pin} {s.ip} {s.port}",
            wait_for="msg retransmission",
            wait_for_timeout=30
        )
        if self.base._ok(out) or pase_sent_successfully(out, "pbkdfparamrequest"):
            return PaseOutputSymbol.PASE_PBKDF_SENT
        return PaseOutputSymbol.SESSION_ERROR

    def _pase_pake1_dup_tag(self) -> PaseOutputSymbol:

        s = self.store
        out = self.base._send(
            f"pase malformed-pake1-duptag {s.node_id} {s.pin} {s.ip} {s.port}",
            wait_for="msg retransmission",
            wait_for_timeout=30
        )
        if self.base._pake1_response_ok(out):
            return PaseOutputSymbol.PASE_PAKE1_SENT
        return PaseOutputSymbol.SESSION_ERROR

    def _pase_pbkdf_wrong_passcode(self) -> PaseOutputSymbol:


        s = self.store
        wrong_pin = WRONG_PASSCODE
        self.base._send(f"pase clear-session {s.node_id} {wrong_pin} {s.ip} {s.port}",
                        wait_for="session", wait_for_timeout=10)
        out = self.base._send(f"pase start-session {s.node_id} {wrong_pin} {s.ip} {s.port}",
                              wait_for="session created and stored", wait_for_timeout=15)
        if not self.base._ok(out):
            return PaseOutputSymbol.SESSION_ERROR
        out = self.base._send(
            f"pase use-pbkdf-request {s.node_id} {wrong_pin} {s.ip} {s.port}",
            wait_for="received pbkdf param response",
            wait_for_timeout=30
        )


        if "received pbkdf param response" in out.lower() and self.base._ok(out):
            return PaseOutputSymbol.PASE_PBKDF_SENT
        return PaseOutputSymbol.SESSION_ERROR
