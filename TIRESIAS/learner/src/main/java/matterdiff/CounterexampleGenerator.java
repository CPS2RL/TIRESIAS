    package matterdiff;

    import net.automatalib.word.Word;
    import java.util.ArrayList;
    import java.util.List;

    public class CounterexampleGenerator {

        private static final String ATT  = "COMM_ATTESTATION_REQUEST";
        private static final String DAC  = "COMM_CERT_CHAIN_REQUEST_DAC";
        private static final String PAI  = "COMM_CERT_CHAIN_REQUEST_PAI";
        private static final String CSR  = "COMM_CSR_REQUEST";
        private static final String ROOT = "COMM_ADD_TRUSTED_ROOT_CERT";
        private static final String NOC  = "COMM_ADD_NOC";
        private static final String ARM  = "COMM_ARM_FAILSAFE";
        private static final String DISABLE = "COMM_DISABLE_FAILSAFE";

        public static List<Word<String>> generateCommissioning() {
            List<Word<String>> ces = new ArrayList<>();
            happyPath(ces);
            disableFailsafeProbes(ces);
            blockASkips(ces);
            blockAOutOfOrder(ces);
            blockARepeats(ces);
            blockASingles(ces);
            blockBSkips(ces);
            blockBOutOfOrder(ces);
            blockBRepeats(ces);
            blockBSingles(ces);
            interBlockSwap(ces);
            interBlockSkipA(ces);
            interBlockSkipB(ces);
            interBlockMixed(ces);
            postNOCProbes(ces);
            return ces;
        }

        private static void happyPath(List<Word<String>> ces) {
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC));
        }


        private static void disableFailsafeProbes(List<Word<String>> ces) {
            ces.add(w(DISABLE, ATT, DAC, PAI, CSR, ROOT, NOC));
            ces.add(w(ARM, DISABLE, ATT, DAC, PAI, CSR, ROOT, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, DISABLE, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, DISABLE));
            ces.add(w(DISABLE, DISABLE));
        }

        private static void blockASkips(List<Word<String>> ces) {
            ces.add(w(DAC, PAI, CSR, ROOT, NOC));
            ces.add(w(ATT, PAI, CSR, ROOT, NOC));
            ces.add(w(ATT, DAC, CSR, ROOT, NOC));
            ces.add(w(PAI, CSR, ROOT, NOC));
            ces.add(w(DAC, CSR, ROOT, NOC));
            ces.add(w(ATT, CSR, ROOT, NOC));
        }

        private static void blockAOutOfOrder(List<Word<String>> ces) {
            ces.add(w(DAC, ATT, PAI, CSR, ROOT, NOC));
            ces.add(w(PAI, ATT, DAC, CSR, ROOT, NOC));
            ces.add(w(ATT, PAI, DAC, CSR, ROOT, NOC));
            ces.add(w(PAI, DAC, ATT, CSR, ROOT, NOC));
            ces.add(w(DAC, PAI, ATT, CSR, ROOT, NOC));
        }

        private static void blockARepeats(List<Word<String>> ces) {
            ces.add(w(ATT, ATT, DAC, PAI, CSR, ROOT, NOC));
            ces.add(w(ATT, DAC, DAC, PAI, CSR, ROOT, NOC));
            ces.add(w(ATT, DAC, PAI, PAI, CSR, ROOT, NOC));
            ces.add(w(ATT, DAC, PAI, ATT, DAC, PAI, CSR, ROOT, NOC));
        }

        private static void blockASingles(List<Word<String>> ces) {
            ces.add(w(ATT));
            ces.add(w(DAC));
            ces.add(w(PAI));
            ces.add(w(ATT, DAC));
            ces.add(w(ATT, PAI));
            ces.add(w(DAC, PAI));
        }

        private static void blockBSkips(List<Word<String>> ces) {
            ces.add(w(ATT, DAC, PAI, ROOT, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT));
            ces.add(w(ATT, DAC, PAI, NOC));
            ces.add(w(ATT, DAC, PAI, ROOT));
            ces.add(w(ATT, DAC, PAI, CSR));
        }

        private static void blockBOutOfOrder(List<Word<String>> ces) {
            ces.add(w(ATT, DAC, PAI, ROOT, CSR, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, NOC, ROOT));
            ces.add(w(ATT, DAC, PAI, NOC, CSR, ROOT));
            ces.add(w(ATT, DAC, PAI, NOC, ROOT, CSR));
            ces.add(w(ATT, DAC, PAI, ROOT, NOC, CSR));
        }

        private static void blockBRepeats(List<Word<String>> ces) {
            ces.add(w(ATT, DAC, PAI, CSR, CSR, ROOT, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, ROOT, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, CSR, ROOT, NOC));
        }

        private static void blockBSingles(List<Word<String>> ces) {
            ces.add(w(CSR));
            ces.add(w(ROOT));
            ces.add(w(NOC));
            ces.add(w(CSR, ROOT));
            ces.add(w(CSR, NOC));
            ces.add(w(ROOT, NOC));
            ces.add(w(CSR, ROOT, NOC));
        }

        private static void interBlockSwap(List<Word<String>> ces) {
            ces.add(w(CSR, ROOT, NOC, ATT, DAC, PAI));
            ces.add(w(CSR, ROOT, NOC, ATT, DAC));
            ces.add(w(CSR, ROOT, NOC, ATT));
            ces.add(w(CSR, ROOT, ATT, DAC, PAI, NOC));
            ces.add(w(CSR, ATT, DAC, PAI, ROOT, NOC));
        }

        private static void interBlockSkipA(List<Word<String>> ces) {
            ces.add(w(CSR, ROOT, NOC));
            ces.add(w(CSR, ROOT, NOC, ATT));
            ces.add(w(CSR, ROOT, NOC, ATT, DAC));
            ces.add(w(CSR, ROOT, NOC, ATT, DAC, PAI));
        }

        private static void interBlockSkipB(List<Word<String>> ces) {
            ces.add(w(ATT, DAC, PAI, NOC));
            ces.add(w(ATT, DAC, PAI, ROOT, NOC));
        }

        private static void interBlockMixed(List<Word<String>> ces) {
            ces.add(w(ATT, CSR, DAC, ROOT, PAI, NOC));
            ces.add(w(ATT, DAC, CSR, PAI, ROOT, NOC));
            ces.add(w(ATT, DAC, CSR, ROOT, PAI, NOC));
            ces.add(w(CSR, ATT, ROOT, DAC, NOC, PAI));
            ces.add(w(ATT, DAC, CSR, ROOT, NOC, PAI));
        }

        private static void postNOCProbes(List<Word<String>> ces) {
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, ATT));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, CSR));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, ROOT));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, NOC));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, DAC));
            ces.add(w(ATT, DAC, PAI, CSR, ROOT, NOC, PAI));
        }

        private static Word<String> w(String... symbols) {
            return Word.fromSymbols(symbols);
        }
    }
