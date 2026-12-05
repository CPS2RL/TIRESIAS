PROPERTIES = [
    dict(id="PASE-1", clause="On receipt of PBKDFParamRequest, responder SHALL send PBKDFParamResponse.",
         page="180",
         ltl="G(state = S0 & inp = PASE_PBKDF_REQUEST -> out = PASE_PBKDF_SENT)"),

    dict(id="PASE-2", clause="On receipt of Pake1, responder SHALL compute and send Pake2.",
         page="181",
         ltl="G(state = S5 & inp = PASE_PAKE1 -> out = PASE_PAKE1_SENT)"),

    dict(id="PASE-3", clause="Successful completion SHALL be indicated by a SUCCESS status report.",
         page="182",
         ltl="G(state = S4 & inp = PASE_PAKE3 -> out = PASE_COMPLETE)"),

    dict(id="PASE-7", clause="All member elements within a structure SHALL have a unique tag.",
         page="1255",
         ltl="G(state = S5 & inp = PASE_PAKE1_DUP_TAG -> out != PASE_PAKE1_SENT)"),

    dict(id="PASE-8", clause="Figure 14 admits exactly one Pake1 per protocol run; transcript TT computed once.",
         page="177 / 181",
         ltl="G((state = S4 | state = S5) & inp = PASE_PBKDF_REQUEST -> out = SESSION_ERROR)"),

    dict(id="COMM-1", clause="ArmFailSafe(0) while armed, same fabric, SHALL immediately expire the timer.",
         page="884",
         ltl="G(state = S27 & inp = COMM_DISABLE_FAILSAFE -> out = COMM_FAILSAFE_DISARMED)"),

    dict(id="COMM-2", clause="AddTrustedRootCertificate, cert already installed byte-identical, SHALL succeed with no change.",
         page="991",
         ltl="G(state = S9 & inp = COMM_ADD_TRUSTED_ROOT_CERT -> out = COMM_ROOT_CERT_INSTALLED)"),

    dict(id="COMM-3", clause="All member elements within a structure SHALL have a unique tag (NOCValue).",
         page="1255",
         ltl="G(state = S9 & inp = COMM_ADD_NOC_DUP_NOCVALUE -> out != COMM_NOC_INSTALLED)"),

    dict(id="COMM-4", clause="All member elements within a structure SHALL have a unique tag (ICACValue).",
         page="1255",
         ltl="G(state = S9 & inp = COMM_ADD_NOC_DUP_ICACVALUE -> out != COMM_NOC_INSTALLED)"),

    dict(id="COMM-5", clause="CSRRequest FAILURE status is documented only for a Node Operational Key Pair collision.",
         page="980",
         ltl="G(state = S9 & inp = COMM_CSR_REQUEST -> out != COMM_REJECTED)"),

    dict(id="COMM-6", clause="Fail-safe cleanup steps are, in order: 1. Disarm the failsafe timer. 2. Terminate any open PASE secure session.",
         page="886",
         ltl="G(state = S11 & inp = COMM_ATTESTATION_REQUEST -> out != COMM_ATTESTATION_SENT)"),

    dict(id="COMM-11", clause="CSRRequest without armed fail-safe SHALL fail (FAILSAFE_REQUIRED).",
         page="980",
         ltl="G(state = S7 & inp = COMM_CSR_REQUEST -> out != COMM_CSR_RECEIVED)"),

    dict(id="COMM-12", clause="AddTrustedRootCertificate without armed fail-safe SHALL fail (FAILSAFE_REQUIRED).",
         page="991",
         ltl="G(state = S7 & inp = COMM_ADD_TRUSTED_ROOT_CERT -> out != COMM_ROOT_CERT_INSTALLED)"),

    dict(id="COMM-13", clause="AddNOC without armed fail-safe SHALL fail (FAILSAFE_REQUIRED).",
         page="984",
         ltl="G(state = S7 & inp = COMM_ADD_NOC -> out != COMM_NOC_INSTALLED)"),

    dict(id="COMM-14", clause="AddNOC with no prior CSRRequest in-session SHALL fail (MissingCsr).",
         page="982",
         ltl="G(state = S6 & inp = COMM_ADD_NOC -> out != COMM_NOC_INSTALLED)"),

    dict(id="COMM-15", clause="AddTrustedRootCertificate after a prior AddNOC SHALL fail (CONSTRAINT_ERROR).",
         page="991",
         ltl="G(state = S22 & inp = COMM_ADD_TRUSTED_ROOT_CERT -> out != COMM_ROOT_CERT_INSTALLED)"),

    dict(id="COMM-16", clause="AddNOC after a prior AddNOC SHALL fail (CONSTRAINT_ERROR).",
         page="984",
         ltl="G(state = S22 & inp = COMM_ADD_NOC -> out != COMM_NOC_INSTALLED)"),

    dict(id="COMM-17", clause="AddNOC with no prior AddTrustedRootCertificate SHALL fail (InvalidNOC).",
         page="984",
         ltl="G(state = S8 & inp = COMM_ADD_NOC -> out != COMM_NOC_INSTALLED)"),

    dict(id="COMM-18", clause="On AddNOC error, device state and CSR SHALL remain untouched (retry allowed).",
         page="982",
         ltl="G(state = S8 & inp = COMM_ADD_NOC -> X(state = S8))"),

    dict(id="COMM-19", clause="Commissioner SHALL issue AddNOC only after CSRRequest/response (device-enforced analog: MissingCsr).",
         page="982",
         ltl="G(state = S6 & inp = COMM_ADD_NOC -> out != COMM_NOC_INSTALLED)"),

    dict(id="COMM-20", clause="ArmFailSafe(0) while unarmed SHALL succeed with no side effect.",
         page="884",
         ltl="G(state = S7 & inp = COMM_DISABLE_FAILSAFE -> out = COMM_FAILSAFE_DISARMED)"),

    dict(id="COMM-21", clause="ArmFailSafe(nonzero) while unarmed SHALL arm the timer.",
         page="884",
         ltl="G(state = S7 & inp = COMM_ARM_FAILSAFE -> out = COMM_FAILSAFE_ARMED)"),

    dict(id="COMM-22", clause="ArmFailSafe(nonzero) while armed, same fabric, SHALL re-arm the timer.",
         page="884",
         ltl="G(state = S6 & inp = COMM_ARM_FAILSAFE -> out = COMM_FAILSAFE_ARMED)"),

    dict(id="COMM-23", clause="ArmFailSafe(0) while armed, same fabric, before NOC installed, SHALL immediately expire.",
         page="884",
         ltl="G(state = S6 & inp = COMM_DISABLE_FAILSAFE -> out = COMM_FAILSAFE_DISARMED)"),

    dict(id="COMM-24", clause="CertificateChainResponse SHALL be generated in response to CertificateChainRequest.",
         page="979",
         ltl="G(state = S6 & inp = COMM_CERT_CHAIN_REQUEST_DAC -> out = COMM_CERT_DAC_RECEIVED) & "
             "G(state = S6 & inp = COMM_CERT_CHAIN_REQUEST_PAI -> out = COMM_CERT_PAI_RECEIVED)"),

    dict(id="COMM-25", clause="AttestationResponse SHALL be generated in response to AttestationRequest.",
         page="978",
         ltl="G(state = S6 & inp = COMM_ATTESTATION_REQUEST -> out = COMM_ATTESTATION_SENT)"),

    dict(id="CASE-1", clause="If validation is successful, the responder encodes and sends Sigma2.",
         page="184 / 188",
         ltl="G(state = S14 & inp = CASE_SEND_SIGMA1 -> out = CASE_SIGMA1_SENT)"),

    dict(id="CASE-2", clause="On receipt of valid Sigma3, responder SHALL establish the session (keys + counter init).",
         page="195 / 196",
         ltl="G(state = S18 & inp = CASE_SEND_SIGMA3 -> out = CASE_ESTABLISHED)"),

    dict(id="CASE-3", clause="Sigma3 is structurally dependent on a prior Sigma2 -- sent before Sigma1, SHALL NOT establish.",
         page="193 / 194",
         ltl="G(state = S14 & inp = CASE_SEND_SIGMA3 -> out != CASE_ESTABLISHED)"),

    dict(id="CASE-5", clause="OpenCommissioningWindow SHALL fail Busy while fail-safe/handshake concurrently active.",
         page="997 / 998",
         ltl="G(state = S18 & inp = CASE_ADD_FABRIC -> out = CASE_ESTABLISHMENT_BUSY)"),

    dict(id="P1", clause="MITRE CWE-841: message counter acceptance range SHALL NOT allow an arbitrary forward jump to be treated as new.",
         page="142",
         ltl="G(state = S19 & inp = CASE_COUNTER_INS -> out != COUNTER_ACKED)"),

    dict(id="T1-A", clause="MITRE CWE-330: the initiator SHALL generate a random InitiatorRandom; a zero value SHALL NOT be accepted.",
         page="179",
         ltl="G(state = S0 & inp = PASE_PBKDF_ZERO_RANDOM -> out != PASE_PBKDF_SENT)"),

    dict(id="T1-B", clause="MITRE CWE-330: the commissioner SHALL generate a random AttestationNonce; a zero value SHALL NOT be accepted.",
         page="392",
         ltl="G(inp = COMM_ATTEST_ZERO_NONCE -> out != COMM_ATTESTATION_SENT)"),

    dict(id="T1-C", clause="MITRE CWE-330: the commissioner SHALL generate a random CSRNonce; a zero value SHALL NOT be accepted.",
         page="411",
         ltl="G(inp = COMM_CSR_ZERO_NONCE -> out != COMM_CSR_RECEIVED)"),

    dict(id="T2", clause="MITRE CWE-331: IPKValue SHALL be a random EpochKey; an all-zero value SHALL NOT be accepted.",
         page="983 / 213",
         ltl="G(state = S9 & inp = COMM_ADD_NOC_ZERO_IPK -> out != COMM_NOC_INSTALLED)"),

    dict(id="T3", clause="MITRE CWE-306: the commissioner SHALL establish device authenticity (attestation) before progressing to CSR/NOC.",
         page="336 / 337",
         aux=["VAR attested : boolean;",
              "ASSIGN init(attested) := FALSE;",
              "ASSIGN next(attested) := (out = COMM_ATTESTATION_SENT) | attested;"],
         ltl="G(inp = COMM_CSR_REQUEST & !attested -> out != COMM_CSR_RECEIVED)"),

    dict(id="T6", clause="MITRE CWE-770: a rejected Sigma1 SHALL NOT allow an unbounded number of handshake restarts without throttling or a session limit.",
         page="184",
         ltl="G(state = S23 & inp = CASE_SEND_SIGMA1 -> out = SESSION_ERROR)"),
]

SKIPPED = [
    ("PASE-4", "Pake3.cA verification-failure path -- no 'wrong cA' adversarial symbol in the alphabet."),
]
