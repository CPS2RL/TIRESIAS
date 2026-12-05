package matterdiff;

import java.util.*;

final class CommContext {

    private static final Map<String, Set<String>> ALLOWED = new HashMap<>();
    static {
        ALLOWED.put("PASE", new HashSet<>(Arrays.asList(
            "PASE_PBKDF_REQUEST", "PASE_PAKE1", "PASE_PAKE3",
            "PASE_PBKDF_ZERO_RANDOM", "PASE_PBKDF_WRONG_PASSCODE")));
        ALLOWED.put("COMMISSIONING", new HashSet<>(Arrays.asList(
            "COMM_ARM_FAILSAFE",
            "COMM_ATTESTATION_REQUEST", "COMM_CERT_CHAIN_REQUEST_DAC",
            "COMM_CERT_CHAIN_REQUEST_PAI", "COMM_CSR_REQUEST",
            "COMM_ADD_TRUSTED_ROOT_CERT", "COMM_ADD_NOC",
            "COMM_ATTEST_ZERO_NONCE", "COMM_CSR_ZERO_NONCE",
            "COMM_ADD_NOC_ZERO_IPK", "COMM_ADD_NOC_DUP_NOCVALUE",
            "COMM_ADD_NOC_DUP_ICACVALUE", "COMM_DISABLE_FAILSAFE")));

        ALLOWED.put("CASE", new HashSet<>(Arrays.asList(
            "CASE_SEND_SIGMA1", "CASE_SEND_SIGMA3",
            "CASE_ADD_FABRIC", "CASE_COUNTER_INS",
            "CASE_SEND_COMMISSIONING_COMPLETE")));
    }

    private final String phase;

    private CommContext(String phase) {
        this.phase = phase;
    }

    static CommContext initial(String phase) {
        return new CommContext(phase.toUpperCase());
    }

    boolean allows(String symbol) {
        return ALLOWED.getOrDefault(phase, Collections.emptySet()).contains(symbol);
    }

    CommContext advance(String symbol) {
        return this;
    }
}
