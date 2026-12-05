package matterdiff;

import de.learnlib.sul.SUL;

import java.util.HashMap;
import java.util.Map;

public class SimulatedSUL implements SUL<String, String> {

    private static final String ATT  = "COMM_ATTESTATION_REQUEST";
    private static final String DAC  = "COMM_CERT_CHAIN_REQUEST_DAC";
    private static final String PAI  = "COMM_CERT_CHAIN_REQUEST_PAI";
    private static final String CSR  = "COMM_CSR_REQUEST";
    private static final String ROOT = "COMM_ADD_TRUSTED_ROOT_CERT";
    private static final String NOC  = "COMM_ADD_NOC";

    private static final String O_ATT   = "COMM_ATTESTATION_SENT";
    private static final String O_DAC   = "COMM_CERT_DAC_RECEIVED";
    private static final String O_PAI   = "COMM_CERT_PAI_RECEIVED";
    private static final String O_CSR   = "COMM_CSR_RECEIVED";
    private static final String O_ROOT  = "COMM_ROOT_CERT_INSTALLED";
    private static final String O_NOC   = "COMM_NOC_INSTALLED";
    private static final String INVALID = "INVALID_STATE";
    private static final String SESSION = "SESSION_ERROR";

    private static final String A = "A_ARMED";
    private static final String B = "B_CSR_DONE";
    private static final String C = "C_ROOT_DONE";
    private static final String D = "D_NOC_WITHOUT_ROOT";
    private static final String E = "E_COMMISSIONED";
    private static final String F = "F_ROOT_AFTER_NOC";

    private static final Map<String, Map<String, String[]>> TABLE = new HashMap<>();

    static {
        t(A, ATT,  A, O_ATT);
        t(A, DAC,  A, O_DAC);
        t(A, PAI,  A, O_PAI);
        t(A, CSR,  B, O_CSR);
        t(A, ROOT, A, INVALID);
        t(A, NOC,  A, INVALID);

        t(B, ATT,  B, O_ATT);
        t(B, DAC,  B, O_DAC);
        t(B, PAI,  B, O_PAI);
        t(B, CSR,  B, O_CSR);
        t(B, ROOT, C, O_ROOT);
        t(B, NOC,  D, O_NOC);

        t(C, ATT,  C, O_ATT);
        t(C, DAC,  C, O_DAC);
        t(C, PAI,  C, O_PAI);
        t(C, CSR,  C, O_CSR);
        t(C, ROOT, C, O_ROOT);
        t(C, NOC,  E, O_NOC);

        t(D, ATT,  D, O_ATT);
        t(D, DAC,  D, SESSION);
        t(D, PAI,  D, SESSION);
        t(D, CSR,  D, INVALID);
        t(D, ROOT, F, O_ROOT);
        t(D, NOC,  D, SESSION);

        t(F, ATT,  F, SESSION);
        t(F, DAC,  F, SESSION);
        t(F, PAI,  F, SESSION);
        t(F, CSR,  F, SESSION);
        t(F, ROOT, F, SESSION);
        t(F, NOC,  E, O_NOC);

        t(E, ATT,  E, SESSION);
        t(E, DAC,  E, SESSION);
        t(E, PAI,  E, SESSION);
        t(E, CSR,  E, SESSION);
        t(E, ROOT, E, SESSION);
        t(E, NOC,  E, SESSION);
    }

    private static void t(String from, String sym, String to, String out) {
        TABLE.computeIfAbsent(from, k -> new HashMap<>()).put(sym, new String[]{to, out});
    }

    private String state = A;

    @Override
    public void pre() {
        state = A;
    }

    @Override
    public void post() {}

    @Override
    public String step(String symbol) {
        Map<String, String[]> row = TABLE.get(state);
        if (row == null || !row.containsKey(symbol)) {
            return INVALID;
        }
        String[] result = row.get(symbol);
        state = result[0];
        return result[1];
    }

    @Override
    public boolean canFork() {
        return false;
    }
}
