import logging

from mapper.mapper import Mapper, HarnessError, rejection_symbol
from mapper.parameter_store import ParameterStore
from learner.alphabet import OutputSymbol
from COMMISSIONING.alphabet import CommInputSymbol, CommOutputSymbol

logger = logging.getLogger(__name__)

ZERO_NONCE_32 = "00" * 32
ZERO_IPK_16   = "00" * 16

_TRANSLATE = {
    OutputSymbol.COMM_FAILSAFE_ARMED:      CommOutputSymbol.COMM_FAILSAFE_ARMED,
    OutputSymbol.COMM_ATTESTATION_SENT:    CommOutputSymbol.COMM_ATTESTATION_SENT,
    OutputSymbol.COMM_CERT_DAC_RECEIVED:   CommOutputSymbol.COMM_CERT_DAC_RECEIVED,
    OutputSymbol.COMM_CERT_PAI_RECEIVED:   CommOutputSymbol.COMM_CERT_PAI_RECEIVED,
    OutputSymbol.COMM_CSR_RECEIVED:        CommOutputSymbol.COMM_CSR_RECEIVED,
    OutputSymbol.COMM_ROOT_CERT_INSTALLED: CommOutputSymbol.COMM_ROOT_CERT_INSTALLED,
    OutputSymbol.COMM_NOC_INSTALLED:       CommOutputSymbol.COMM_NOC_INSTALLED,
    OutputSymbol.COMM_ACL_WRITTEN:         CommOutputSymbol.COMM_ACL_WRITTEN,
    OutputSymbol.COMM_REJECTED:             CommOutputSymbol.COMM_REJECTED,
    OutputSymbol.AUTH_FAILED:              CommOutputSymbol.AUTH_FAILED,
    OutputSymbol.SESSION_ERROR:            CommOutputSymbol.SESSION_ERROR,
    OutputSymbol.INVALID_STATE:            CommOutputSymbol.SESSION_ERROR,
    OutputSymbol.TIMEOUT:                  CommOutputSymbol.TIMEOUT,
}


class CommMapper:
    def __init__(self, store: ParameterStore, base_mapper: Mapper, lifecycle=None):
        self.store     = store
        self.base      = base_mapper
        self.lifecycle = lifecycle

    def execute(self, symbol: CommInputSymbol) -> CommOutputSymbol:
        self.base.last_status = None
        self.base.last_sent   = False
        handlers = {
            CommInputSymbol.COMM_ARM_FAILSAFE:           self.base._comm_arm_failsafe,
            CommInputSymbol.COMM_ATTESTATION_REQUEST:    self.base._comm_attestation,
            CommInputSymbol.COMM_CERT_CHAIN_REQUEST_DAC: self.base._comm_cert_dac,
            CommInputSymbol.COMM_CERT_CHAIN_REQUEST_PAI: self.base._comm_cert_pai,
            CommInputSymbol.COMM_CSR_REQUEST:            self.base._comm_csr,
            CommInputSymbol.COMM_ADD_TRUSTED_ROOT_CERT:  self.base._comm_add_root,
            CommInputSymbol.COMM_ADD_NOC:                self.base._comm_add_noc,
            CommInputSymbol.COMM_ATTEST_ZERO_NONCE:       self._comm_attest_zero_nonce,
            CommInputSymbol.COMM_CSR_ZERO_NONCE:          self._comm_csr_zero_nonce,
            CommInputSymbol.COMM_ADD_NOC_ZERO_IPK:        self._comm_add_noc_zero_ipk,
            CommInputSymbol.COMM_ADD_NOC_DUP_NOCVALUE:    self._comm_add_noc_dup_nocvalue,
            CommInputSymbol.COMM_ADD_NOC_DUP_ICACVALUE:   self._comm_add_noc_dup_icacvalue,
            CommInputSymbol.COMM_DISABLE_FAILSAFE:        self._comm_disable_failsafe,
        }
        try:
            out = handlers[symbol]()
        except HarnessError:
            raise
        except Exception:
            logger.exception("exception in COMM handler for %s", symbol)
            return CommOutputSymbol.SESSION_ERROR

        if isinstance(out, CommOutputSymbol):
            return out
        return _TRANSLATE.get(out, CommOutputSymbol.SESSION_ERROR)

    def _comm_attest_zero_nonce(self) -> CommOutputSymbol:
        s = self.store
        out = self.base._send(
            f"pase send-attestation-request {s.node_id} {s.pin} {s.ip} {s.port} hex:{ZERO_NONCE_32}",
            wait_for="attestationresponse",
            wait_for_timeout=30
        )
        if self.base._ok(out):
            return CommOutputSymbol.COMM_ATTESTATION_SENT
        return CommOutputSymbol.SESSION_ERROR

    def _comm_csr_zero_nonce(self) -> CommOutputSymbol:
        self.base._send_csr_request(f"hex:{ZERO_NONCE_32}")
        out = self.base._finish_csr(OutputSymbol.COMM_CSR_RECEIVED)
        if out is OutputSymbol.COMM_CSR_RECEIVED:
            return CommOutputSymbol.COMM_CSR_RECEIVED
        return _TRANSLATE.get(out, CommOutputSymbol.SESSION_ERROR)

    def _comm_add_noc_zero_ipk(self) -> CommOutputSymbol:
        if not self.store.noc_hex or not self.store.icac_hex:
            return CommOutputSymbol.SESSION_ERROR
        s = self.store
        self.base._send(
            f"pase send-add-noc {s.node_id} {s.pin} {s.ip} {s.port} "
            f"hex:{s.noc_hex} hex:{ZERO_IPK_16} {s.fabric_id} {s.vendor_id} "
            f"--icac-value hex:{s.icac_hex}",
            wait_for="nocresponse",
            wait_for_timeout=30
        )
        return self._noc_result(CommOutputSymbol.COMM_NOC_INSTALLED)

    def _comm_add_noc_dup_nocvalue(self) -> CommOutputSymbol:
        if not self.store.noc_hex or not self.store.icac_hex:
            return CommOutputSymbol.SESSION_ERROR
        s = self.store
        self.base._send(
            f"pase malformed-addnoc-duplicatenoc {s.node_id} {s.pin} {s.ip} {s.port} "
            f"hex:{s.noc_hex} hex:{s.icac_hex}",
            wait_for="nocresponse statuscode",
            wait_for_timeout=30
        )
        return self._noc_result(CommOutputSymbol.COMM_NOC_INSTALLED)

    def _comm_add_noc_dup_icacvalue(self) -> CommOutputSymbol:
        if not self.store.noc_hex or not self.store.icac_hex:
            return CommOutputSymbol.SESSION_ERROR
        s = self.store
        self.base._send(
            f"pase malformed-addnoc-icacduplicate {s.node_id} {s.pin} {s.ip} {s.port} "
            f"hex:{s.noc_hex} hex:{s.icac_hex}",
            wait_for="nocresponse statuscode",
            wait_for_timeout=30
        )
        return self._noc_result(CommOutputSymbol.COMM_NOC_INSTALLED)

    def _comm_disable_failsafe(self) -> CommOutputSymbol:


        if self.lifecycle is None:
            logger.warning("COMM_DISABLE_FAILSAFE needs lifecycle/beta access -- none wired in")
            return CommOutputSymbol.SESSION_ERROR
        revoked, window_status = self.lifecycle.revoke_commissioning_window()
        if not revoked:
            logger.warning("COMM_DISABLE_FAILSAFE: revoke-commissioning failed "
                           "(WindowStatus=%s after attempt)", window_status)
            return CommOutputSymbol.SESSION_ERROR
        out = self.base._arm_failsafe_timer(0)
        if out is OutputSymbol.COMM_FAILSAFE_ARMED:
            return CommOutputSymbol.COMM_FAILSAFE_DISARMED
        return _TRANSLATE.get(out, CommOutputSymbol.SESSION_ERROR)

    def _noc_result(self, success: CommOutputSymbol) -> CommOutputSymbol:
        status = self.base.last_status
        if status is None:
            return CommOutputSymbol.SESSION_ERROR
        rejected = rejection_symbol(status)
        if rejected is None:
            return success
        return _TRANSLATE.get(rejected, CommOutputSymbol.SESSION_ERROR)
