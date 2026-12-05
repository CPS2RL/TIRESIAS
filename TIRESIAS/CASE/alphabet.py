from enum import Enum, auto


class CaseInputSymbol(Enum):
    CASE_START_SESSION               = auto()
    CASE_SEND_SIGMA1                 = auto()
    CASE_SEND_SIGMA3                 = auto()
    CASE_SEND_COMMISSIONING_COMPLETE = auto()
    CASE_ADD_FABRIC                  = auto()
    CASE_COUNTER_INS                 = auto()


class CaseOutputSymbol(Enum):
    CASE_SESSION_STARTED         = auto()
    CASE_SIGMA1_SENT              = auto()
    CASE_ESTABLISHED              = auto()
    CASE_COMMISSIONING_COMPLETE   = auto()
    AUTH_FAILED                   = auto()
    SESSION_ERROR                 = auto()
    INVALID_STATE                 = auto()
    TIMEOUT                       = auto()
    CASE_FABRIC_ADDED             = auto()
    CASE_FABRIC_TABLE_FULL        = auto()
    CASE_ESTABLISHMENT_BUSY       = auto()
    COUNTER_ACKED                 = auto()
    COUNTER_NOT_ACKED             = auto()
