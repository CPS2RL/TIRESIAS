from enum import Enum, auto


class PaseInputSymbol(Enum):
    PASE_START              = auto()
    PASE_PBKDF_REQUEST      = auto()
    PASE_PAKE1              = auto()
    PASE_PAKE3              = auto()
    PASE_PBKDF_ZERO_RANDOM  = auto()
    PASE_PAKE1_DUP_TAG      = auto()
    PASE_PBKDF_WRONG_PASSCODE = auto()


class PaseOutputSymbol(Enum):
    PASE_SESSION_STARTED = auto()
    PASE_PBKDF_SENT       = auto()
    PASE_PAKE1_SENT       = auto()
    PASE_COMPLETE         = auto()
    AUTH_FAILED           = auto()
    SESSION_ERROR         = auto()
    TIMEOUT               = auto()
