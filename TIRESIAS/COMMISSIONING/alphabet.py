from enum import Enum, auto


class CommInputSymbol(Enum):
    COMM_ARM_FAILSAFE           = auto()
    COMM_ATTESTATION_REQUEST    = auto()
    COMM_CERT_CHAIN_REQUEST_DAC = auto()
    COMM_CERT_CHAIN_REQUEST_PAI = auto()
    COMM_CSR_REQUEST            = auto()
    COMM_ADD_TRUSTED_ROOT_CERT  = auto()
    COMM_ADD_NOC                = auto()
    COMM_ATTEST_ZERO_NONCE      = auto()
    COMM_CSR_ZERO_NONCE         = auto()
    COMM_ADD_NOC_ZERO_IPK       = auto()
    COMM_ADD_NOC_DUP_NOCVALUE   = auto()
    COMM_ADD_NOC_DUP_ICACVALUE  = auto()
    COMM_DISABLE_FAILSAFE       = auto()


class CommOutputSymbol(Enum):
    COMM_FAILSAFE_ARMED      = auto()
    COMM_FAILSAFE_DISARMED   = auto()
    COMM_ATTESTATION_SENT    = auto()
    COMM_CERT_DAC_RECEIVED   = auto()
    COMM_CERT_PAI_RECEIVED   = auto()
    COMM_CSR_RECEIVED        = auto()
    COMM_ROOT_CERT_INSTALLED = auto()
    COMM_NOC_INSTALLED       = auto()
    COMM_ACL_WRITTEN         = auto()
    COMM_REJECTED            = auto()

    AUTH_FAILED              = auto()
    SESSION_ERROR            = auto()
    INVALID_STATE            = auto()
    TIMEOUT                  = auto()
