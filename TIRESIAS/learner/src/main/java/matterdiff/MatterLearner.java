package matterdiff;

import de.learnlib.algorithm.ttt.mealy.TTTLearnerMealy;
import de.learnlib.acex.AcexAnalyzers;
import de.learnlib.oracle.MembershipOracle;
import de.learnlib.oracle.membership.SULOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.query.Query;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.alphabet.Alphabets;
import net.automatalib.automaton.transducer.CompactMealy;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.serialization.dot.GraphDOT;
import net.automatalib.util.automaton.Automata;
import net.automatalib.word.Word;
import net.automatalib.word.WordBuilder;

import java.io.*;
import java.nio.file.*;
import java.util.*;

public class MatterLearner {

    private static final int    MAX_DEPTH = 10;

    private static final String PROJECT_DIR =
        System.getenv().getOrDefault("MATTERDIFF_HOME", System.getProperty("user.dir"));
    private static final String CACHE_DIR = PROJECT_DIR + "/cache";
    private static final String FSM_DIR   = PROJECT_DIR + "/fsm";

    public static void main(String[] args) throws IOException {
        String phase     = args.length > 0 ? args[0] : "PASE";
        String dotFile   = FSM_DIR + "/" + phase.toLowerCase() + "_fsm.dot";
        String cacheFile = CACHE_DIR + "/" + phase.toLowerCase() + "_cache.log";

        Files.createDirectories(Paths.get(CACHE_DIR));
        Files.createDirectories(Paths.get(FSM_DIR));

        Alphabet<String> alphabet = buildAlphabet(phase);

        MatterSUL sul = new MatterSUL();
        MembershipOracle.MealyMembershipOracle<String, String> sulOracle = new SULOracle<>(sul);
        SmartCachingOracle oracle = new SmartCachingOracle(sulOracle, cacheFile);

        TTTLearnerMealy<String, String> learner =
            new TTTLearnerMealy<>(alphabet, oracle, AcexAnalyzers.BINARY_SEARCH_BWD);

        long startMs = System.currentTimeMillis();
        MealyMachine<?, String, ?, String> fsm =
            runGuidedWpLearning(learner, oracle, alphabet, phase);
        long elapsedMs = System.currentTimeMillis() - startMs;

        System.out.println("States    : " + fsm.size());
        System.out.println("Hits      : " + oracle.hits
            + "  (MQ " + oracle.hitsMQ + " / EQ " + oracle.hitsEQ + ")");
        System.out.println("Misses    : " + oracle.misses
            + "  (MQ " + oracle.missesMQ + " / EQ " + oracle.missesEQ + ")");
        System.out.println("Capped    : " + oracle.capped
            + "  (MQ " + oracle.cappedMQ + " / EQ " + oracle.cappedEQ + ")");
        System.out.println("Queries   : MQ " + (oracle.hitsMQ + oracle.missesMQ + oracle.cappedMQ)
            + " / EQ "  + (oracle.hitsEQ + oracle.missesEQ + oracle.cappedEQ)
            + "   (device-touching: MQ " + oracle.missesMQ
            + " / EQ " + oracle.missesEQ + ")");
        System.out.println("Time      : " + formatDuration(elapsedMs)
            + " (" + (oracle.misses > 0 ? String.format("%.1fs/device-query", elapsedMs / 1000.0 / oracle.misses) : "n/a") + ")");

        try (FileWriter fw = new FileWriter(dotFile)) {
            GraphDOT.write(fsm, alphabet, fw);
        }
        System.out.println("FSM       -> " + dotFile);

        sul.close();
    }

    static MealyMachine<?, String, ?, String> runGuidedWpLearning(
            TTTLearnerMealy<String, String> learner,
            SmartCachingOracle oracle,
            Alphabet<String> alphabet,
            String phase) {

        MatterSUL.queryType = "MQ";
        learner.startLearning();

        long runStartMs = System.currentTimeMillis();
        int round = 0;
        Set<String> validFirstSymbols = getValidFirstSymbols(phase);

        Map<Word<String>, Word<String>> verifiedConsistent = new HashMap<>();

        while (true) {
            MealyMachine<?, String, ?, String> hyp = learner.getHypothesisModel();
            round++;

            CompactMealy<String, String> minHyp = new CompactMealy<>(alphabet);
            Automata.minimize(hyp, alphabet, minHyp);

            System.out.printf("[Round %02d] Hypothesis has %d states (minimal: %d) — running guided Wp-method. [elapsed %s, %d device queries so far]%n",
                round, hyp.size(), minHyp.size(), formatDuration(System.currentTimeMillis() - runStartMs), oracle.misses);

            Set<Word<String>> W = buildW(minHyp, alphabet, phase);
            List<Word<String>> P = buildWConsistentStateCover(minHyp, alphabet, W, validFirstSymbols);

            System.out.printf("[Round %02d] |P|=%d  |W|=%d%n", round, P.size(), W.size());

            DefaultQuery<String, Word<String>> ce = null;

            MatterSUL.queryType = "EQ";

            outer0:
            for (Word<String> seed : buildDomainSeeds(phase)) {
                if (seed.size() > MAX_DEPTH) continue;
                if (!isLegalWord(seed, phase)) continue;
                ce = queryAndCheckMemoized(minHyp, oracle, seed, verifiedConsistent);
                if (ce != null) break outer0;
            }

            if (ce == null) {
                outer:
                for (Word<String> p : P) {
                    for (Word<String> w : W) {
                        Word<String> test = p.concat(w);
                        if (test.size() > MAX_DEPTH) continue;
                        if (!isLegalWord(test, phase)) continue;
                        ce = queryAndCheckMemoized(minHyp, oracle, test, verifiedConsistent);
                        if (ce != null) break outer;
                    }
                }
            }

            if (ce == null) {
                outer2:
                for (Word<String> p : P) {
                    for (String a : alphabet) {
                        Word<String> pa = p.append(a);
                        for (Word<String> w : W) {
                            Word<String> test = pa.concat(w);
                            if (test.size() > MAX_DEPTH) continue;
                            if (!isLegalWord(test, phase)) continue;
                            ce = queryAndCheckMemoized(minHyp, oracle, test, verifiedConsistent);
                            if (ce != null) break outer2;
                        }
                    }
                }
            }

            if (ce == null) {
                System.out.printf("[Round %02d] Wp-method found no counterexample — learning complete.%n", round);
                writeAccessSequences(phase, P);
                return minHyp;
            }

            boolean allErrors = ce.getOutput().asList().stream()
                .allMatch(o -> "SESSION_ERROR".equals(o));
            if (allErrors && ce.getInput().size() == 1) {
                System.out.printf("[Round %02d] WARN: single-symbol CE all SESSION_ERROR — device not ready, skipping.%n", round);
                continue;
            }

            ce = trimToDisagreement(ce, minHyp, oracle);
            if (ce == null) {
                System.out.printf("[Round %02d] CE trimming produced null — skipping.%n", round);
                continue;
            }

            System.out.printf("[Round %02d] CE: %s%n", round, wordToStr(ce.getInput()));
            System.out.printf("            hyp=%s%n", wordToStr(minHyp.computeOutput(ce.getInput())));
            System.out.printf("            sul=%s%n", wordToStr(ce.getOutput()));

            MatterSUL.queryType = "MQ";
            boolean refined = learner.refineHypothesis(ce);
            if (!refined) {
                System.out.printf("[Round %02d] WARNING: TTT did not refine on CE — forcing termination.%n", round);
                return minHyp;
            }
        }
    }

    private static void writeAccessSequences(String phase, List<Word<String>> P) {
        try {
            Files.createDirectories(Paths.get(FSM_DIR));
            String path = FSM_DIR + "/" + phase.toLowerCase() + "_access_sequences.json";
            StringBuilder sb = new StringBuilder("{\n");
            for (int i = 0; i < P.size(); i++) {
                sb.append("  \"q").append(i).append("\": [");
                Word<String> w = P.get(i);
                for (int j = 0; j < w.size(); j++) {
                    if (j > 0) sb.append(", ");
                    sb.append('"').append(w.getSymbol(j)).append('"');
                }
                sb.append(']');
                sb.append(i < P.size() - 1 ? ",\n" : "\n");
            }
            sb.append("}\n");
            Files.write(Paths.get(path), sb.toString().getBytes());
            System.out.printf("Wrote %d access sequences to %s%n", P.size(), path);
        } catch (IOException e) {
            System.err.println("writeAccessSequences failed: " + e.getMessage());
        }
    }

    private static boolean isLegalWord(Word<String> w, String phase) {
        if (w.isEmpty()) return true;
        Set<String> validFirst = getValidFirstSymbols(phase);
        if (!validFirst.contains(w.getSymbol(0))) return false;
        CommContext ctx = CommContext.initial(phase);
        for (String sym : w) {
            if (!ctx.allows(sym)) return false;
            ctx = ctx.advance(sym);
        }
        if (hasAdjacentTwin(w, phase)) return false;
        return true;
    }

    private static final Map<String, List<Set<String>>> TWIN_GROUPS_BY_PHASE = new HashMap<>();
    static {
        TWIN_GROUPS_BY_PHASE.put("COMMISSIONING", Arrays.asList(
            new HashSet<>(Arrays.asList("COMM_ATTESTATION_REQUEST", "COMM_ATTEST_ZERO_NONCE")),
            new HashSet<>(Arrays.asList("COMM_CSR_REQUEST", "COMM_CSR_ZERO_NONCE")),
            new HashSet<>(Arrays.asList("COMM_ADD_NOC", "COMM_ADD_NOC_ZERO_IPK", "COMM_ADD_NOC_DUP_NOCVALUE", "COMM_ADD_NOC_DUP_ICACVALUE"))
        ));
        TWIN_GROUPS_BY_PHASE.put("PASE", Arrays.asList(
            new HashSet<>(Arrays.asList("PASE_PBKDF_REQUEST", "PASE_PBKDF_ZERO_RANDOM", "PASE_PBKDF_WRONG_PASSCODE")),
            new HashSet<>(Arrays.asList("PASE_PAKE1", "PASE_PAKE1_DUP_TAG"))
        ));
    }

    private static boolean hasAdjacentTwin(Word<String> w, String phase) {
        List<Set<String>> groups = TWIN_GROUPS_BY_PHASE.getOrDefault(phase.toUpperCase(), Collections.emptyList());
        for (int i = 0; i + 1 < w.size(); i++) {
            String a = w.getSymbol(i);
            String b = w.getSymbol(i + 1);
            if (a.equals(b)) continue;
            for (Set<String> group : groups) {
                if (group.contains(a) && group.contains(b)) return true;
            }
        }
        return false;
    }

    private static Set<String> getValidFirstSymbols(String phase) {
        switch (phase.toUpperCase()) {
            case "PASE":

                return new HashSet<>(Arrays.asList(
                    "PASE_PBKDF_REQUEST",
                    "PASE_PBKDF_ZERO_RANDOM",
                    "PASE_PBKDF_WRONG_PASSCODE"));
            case "COMMISSIONING":

                return new HashSet<>(Arrays.asList(
                    "COMM_ARM_FAILSAFE",
                    "COMM_ATTESTATION_REQUEST",
                    "COMM_CERT_CHAIN_REQUEST_DAC",
                    "COMM_CERT_CHAIN_REQUEST_PAI",
                    "COMM_CSR_REQUEST",
                    "COMM_ADD_TRUSTED_ROOT_CERT",
                    "COMM_ADD_NOC",
                    "COMM_ATTEST_ZERO_NONCE",
                    "COMM_CSR_ZERO_NONCE",
                    "COMM_ADD_NOC_ZERO_IPK",
                    "COMM_ADD_NOC_DUP_NOCVALUE",
                    "COMM_ADD_NOC_DUP_ICACVALUE",
                    "COMM_DISABLE_FAILSAFE"));
            case "CASE":

                return new HashSet<>(Arrays.asList(
                    "CASE_SEND_SIGMA1",
                    "CASE_SEND_SIGMA3",
                    "CASE_ADD_FABRIC",
                    "CASE_COUNTER_INS",
                    "CASE_SEND_COMMISSIONING_COMPLETE"));
            default:
                return new HashSet<>();
        }
    }

    private static DefaultQuery<String, Word<String>> trimToDisagreement(
            DefaultQuery<String, Word<String>> ce,
            MealyMachine<?, String, ?, String> minHyp,
            SmartCachingOracle oracle) {

        Word<String> input  = ce.getInput();
        Word<String> sulOut = ce.getOutput();

        for (int len = 1; len <= input.size(); len++) {
            Word<String> prefix    = input.prefix(len);
            Word<String> hypPrefix = minHyp.computeOutput(prefix);
            Word<String> sulPrefix = sulOut.prefix(len);

            if (!hypPrefix.equals(sulPrefix)) {
                DefaultQuery<String, Word<String>> trimmed = new DefaultQuery<>(prefix);
                trimmed.answer(sulPrefix);
                return trimmed;
            }
        }
        return null;
    }

    private static DefaultQuery<String, Word<String>> queryAndCheck(
            MealyMachine<?, String, ?, String> minHyp,
            SmartCachingOracle oracle,
            Word<String> test) {

        Word<String> hypOut = minHyp.computeOutput(test);
        DefaultQuery<String, Word<String>> q = new DefaultQuery<>(test);
        oracle.capEnabled = false;
        oracle.processQueries(Collections.singletonList(q));
        oracle.capEnabled = true;

        if (!hypOut.equals(q.getOutput())) {
            return q;
        }
        return null;
    }

    private static DefaultQuery<String, Word<String>> queryAndCheckMemoized(
            MealyMachine<?, String, ?, String> minHyp,
            SmartCachingOracle oracle,
            Word<String> test,
            Map<Word<String>, Word<String>> verified) {

        Word<String> hypOut = minHyp.computeOutput(test);
        Word<String> prev = verified.get(test);
        if (prev != null && prev.equals(hypOut)) {
            return null;
        }

        DefaultQuery<String, Word<String>> ce = queryAndCheck(minHyp, oracle, test);
        if (ce == null) {
            verified.put(test, hypOut);
        } else {
            verified.remove(test);
        }
        return ce;
    }

    static Set<Word<String>> buildW(
            MealyMachine<?, String, ?, String> minHyp,
            Alphabet<String> alphabet,
            String phase) {

        Set<Word<String>> W = new LinkedHashSet<>();

        for (String a : alphabet) {
            W.add(Word.fromSymbols(a));
        }

        for (Word<String> seq : buildHappyPath(phase)) {
            for (int i = 0; i < seq.size(); i++) {
                Word<String> suffix = seq.suffix(seq.size() - i);
                if (!suffix.isEmpty()) {
                    W.add(suffix);
                }
            }
        }

        W.addAll(computeSeparatingSuffixes(minHyp, alphabet));

        return W;
    }

    private static List<Word<String>> buildHappyPath(String phase) {
        List<Word<String>> seqs = new ArrayList<>();
        switch (phase.toUpperCase()) {
            case "PASE":
                seqs.add(Word.fromSymbols(
                    "PASE_PBKDF_REQUEST", "PASE_PAKE1", "PASE_PAKE3"));
                break;
            case "COMMISSIONING":
                seqs.add(Word.fromSymbols(
                    "COMM_ATTESTATION_REQUEST",
                    "COMM_CERT_CHAIN_REQUEST_DAC",
                    "COMM_CERT_CHAIN_REQUEST_PAI",
                    "COMM_CSR_REQUEST",
                    "COMM_ADD_TRUSTED_ROOT_CERT",
                    "COMM_ADD_NOC"));
                break;
            case "CASE":
                seqs.add(Word.fromSymbols(
                    "CASE_SEND_SIGMA1", "CASE_SEND_SIGMA3"));
                break;
        }
        return seqs;
    }

    private static final int MAX_SEPARATORS = 20;

    static <S> Set<Word<String>> computeSeparatingSuffixes(
            MealyMachine<S, String, ?, String> minHyp,
            Alphabet<String> alphabet) {

        List<Word<String>> separators = new ArrayList<>();
        List<S> states = new ArrayList<>(minHyp.getStates());
        int n = states.size();

        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                Word<String> sep = findSeparator(minHyp, alphabet, states.get(i), states.get(j));
                if (sep != null && sep.size() <= MAX_DEPTH) {
                    separators.add(sep);
                }
            }
        }

        separators.sort(Comparator.comparingInt(Word::size));
        Set<Word<String>> bounded = new LinkedHashSet<>();
        for (Word<String> sep : separators) {
            if (bounded.size() >= MAX_SEPARATORS) break;
            bounded.add(sep);
        }

        return bounded;
    }

    static <S> Word<String> findSeparator(
            MealyMachine<S, String, ?, String> minHyp,
            Alphabet<String> alphabet,
            S s1, S s2) {

        Queue<Object[]> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();

        queue.add(new Object[]{s1, s2, Word.epsilon()});
        visited.add(s1.toString() + "|" + s2.toString());

        while (!queue.isEmpty()) {
            Object[] entry = queue.poll();
            S a            = (S) entry[0];
            S b            = (S) entry[1];
            Word<String> w = (Word<String>) entry[2];

            if (w.size() > MAX_DEPTH) continue;

            for (String sym : alphabet) {
                String outA = minHyp.getOutput(a, sym);
                String outB = minHyp.getOutput(b, sym);
                Word<String> suffix = w.append(sym);

                if (outA != null && outB != null && !outA.equals(outB)) {
                    return suffix;
                }

                S succA = minHyp.getSuccessor(a, sym);
                S succB = minHyp.getSuccessor(b, sym);

                if (succA != null && succB != null && !succA.equals(succB)) {
                    String key = succA.toString() + "|" + succB.toString();
                    if (!visited.contains(key) && suffix.size() < MAX_DEPTH) {
                        visited.add(key);
                        queue.add(new Object[]{succA, succB, suffix});
                    }
                }
            }
        }
        return null;
    }

    static <S> List<Word<String>> buildWConsistentStateCover(
            MealyMachine<S, String, ?, String> minHyp,
            Alphabet<String> alphabet,
            Set<Word<String>> W,
            Set<String> validFirstSymbols) {

        List<Word<String>> cover = new ArrayList<>();
        List<Map<Word<String>, String>> signatures = new ArrayList<>();
        Map<S, Word<String>> visited = new LinkedHashMap<>();

        S init = minHyp.getInitialState();
        cover.add(Word.epsilon());
        signatures.add(computeSignature(minHyp, init, W));
        visited.put(init, Word.epsilon());

        Queue<S> queue = new ArrayDeque<>();
        queue.add(init);

        while (!queue.isEmpty()) {
            S state = queue.poll();
            Word<String> access = visited.get(state);
            if (access.size() >= MAX_DEPTH) continue;

            for (String a : alphabet) {
                if (access.isEmpty() && !validFirstSymbols.contains(a)) continue;

                S succ = minHyp.getSuccessor(state, a);
                if (succ == null || visited.containsKey(succ)) continue;

                Word<String> next = access.append(a);
                visited.put(succ, next);

                Map<Word<String>, String> sig = computeSignature(minHyp, succ, W);

                if (!signatureExists(sig, signatures)) {
                    cover.add(next);
                    signatures.add(sig);
                }
                queue.add(succ);
            }
        }

        return cover;
    }

    private static <S> Map<Word<String>, String> computeSignature(
            MealyMachine<S, String, ?, String> minHyp,
            S state,
            Set<Word<String>> W) {

        Map<Word<String>, String> sig = new LinkedHashMap<>();
        for (Word<String> w : W) {
            if (w.isEmpty()) continue;
            StringBuilder sb = new StringBuilder();
            S cur = state;
            boolean valid = true;
            for (String sym : w) {
                String o = minHyp.getOutput(cur, sym);
                if (o == null) { valid = false; break; }
                sb.append(o).append(",");
                cur = minHyp.getSuccessor(cur, sym);
                if (cur == null) { valid = false; break; }
            }
            sig.put(w, valid ? sb.toString() : "null");
        }
        return sig;
    }

    private static boolean signatureExists(
            Map<Word<String>, String> sig,
            List<Map<Word<String>, String>> existing) {

        for (Map<Word<String>, String> e : existing) {
            if (e.equals(sig)) return true;
        }
        return false;
    }

    static List<Word<String>> buildDomainSeeds(String phase) {
        List<Word<String>> seqs = new ArrayList<>();
        switch (phase.toUpperCase()) {
            case "PASE":
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PAKE1", "PASE_PAKE3"));
                seqs.add(Word.fromSymbols("PASE_PAKE1"));
                seqs.add(Word.fromSymbols("PASE_PAKE3"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PAKE3"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PBKDF_REQUEST"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PAKE1", "PASE_PAKE1"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PAKE1", "PASE_PBKDF_REQUEST"));
                seqs.add(Word.fromSymbols("PASE_PAKE1", "PASE_PAKE3"));
                seqs.add(Word.fromSymbols("PASE_PAKE3", "PASE_PAKE3"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_ZERO_RANDOM", "PASE_PAKE1", "PASE_PAKE3"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PAKE1_DUP_TAG", "PASE_PAKE3"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_WRONG_PASSCODE"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_WRONG_PASSCODE", "PASE_PAKE1"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PAKE1", "PASE_PAKE3", "PASE_PBKDF_REQUEST"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PAKE1", "PASE_PAKE3", "PASE_PAKE1"));
                seqs.add(Word.fromSymbols("PASE_PBKDF_REQUEST", "PASE_PAKE1", "PASE_PAKE3", "PASE_PAKE3"));
                break;
            case "COMMISSIONING":
                seqs.add(Word.fromSymbols(
                        "COMM_CSR_REQUEST", "COMM_DISABLE_FAILSAFE",
                        "COMM_ARM_FAILSAFE", "COMM_ADD_TRUSTED_ROOT_CERT",
                        "COMM_ARM_FAILSAFE", "COMM_CSR_REQUEST"));
                seqs.addAll(CounterexampleGenerator.generateCommissioning());
                break;
            case "CASE":
                seqs.add(Word.fromSymbols("CASE_ADD_FABRIC", "CASE_SEND_SIGMA1",
                        "CASE_SEND_SIGMA1", "CASE_ADD_FABRIC"));
                seqs.add(Word.fromSymbols("CASE_SEND_SIGMA1", "CASE_SEND_SIGMA3"));
                seqs.add(Word.fromSymbols("CASE_SEND_SIGMA3"));
                seqs.add(Word.fromSymbols("CASE_SEND_SIGMA1", "CASE_SEND_SIGMA1"));
                seqs.add(Word.fromSymbols("CASE_SEND_SIGMA1", "CASE_SEND_SIGMA3", "CASE_SEND_SIGMA1"));
                seqs.add(Word.fromSymbols("CASE_SEND_SIGMA1", "CASE_SEND_SIGMA3", "CASE_SEND_SIGMA3"));
                seqs.add(Word.fromSymbols("CASE_SEND_SIGMA3", "CASE_SEND_SIGMA1"));
                seqs.add(Word.fromSymbols("CASE_SEND_SIGMA3", "CASE_SEND_SIGMA3"));

                seqs.add(Word.fromSymbols("CASE_ADD_FABRIC", "CASE_ADD_FABRIC"));
                break;
        }
        return seqs;
    }

    static class SmartCachingOracle
            implements MembershipOracle.MealyMembershipOracle<String, String> {

        private final MembershipOracle.MealyMembershipOracle<String, String> delegate;
        private final String cacheFile;
        private final Map<String, Word<String>> cache = new LinkedHashMap<>();
        long    hits      = 0;
        long    misses    = 0;
        long    capped    = 0;
        boolean capEnabled = true;

        long    hitsMQ = 0, hitsEQ = 0;
        long    missesMQ = 0, missesEQ = 0;
        long    cappedMQ = 0, cappedEQ = 0;

        SmartCachingOracle(MembershipOracle.MealyMembershipOracle<String, String> delegate,
                           String cacheFile) throws IOException {
            this.delegate  = delegate;
            this.cacheFile = cacheFile;
            loadFromFile();
        }

        private void loadFromFile() throws IOException {
            Path p = Paths.get(cacheFile);
            if (!Files.exists(p)) return;
            try (BufferedReader br = Files.newBufferedReader(p)) {
                String line;
                while ((line = br.readLine()) != null) {
                    line = line.trim();
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    String[] parts = line.split("\\|", 2);
                    if (parts.length != 2) continue;
                    Word<String> input  = strToWord(parts[0]);
                    Word<String> output = strToWord(parts[1]);
                    if (input.isEmpty() || output.isEmpty()) continue;
                    if (input.size() != output.size()) continue;
                    if (output.asList().contains(null) || output.asList().contains("null")) continue;
                    cache.put(parts[0].trim(), output);
                }
            }
            System.out.println("Loaded " + cache.size() + " entries from cache.");
        }

        private void writeEntry(Word<String> input, Word<String> output) {
            try (BufferedWriter bw = Files.newBufferedWriter(
                    Paths.get(cacheFile),
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND)) {
                bw.write(wordToStr(input) + "|" + wordToStr(output));
                bw.newLine();
                bw.flush();
            } catch (IOException e) {
                System.err.println("Cache write error: " + e.getMessage());
            }
        }

        private Word<String> sessionErrorWord(int len) {
            WordBuilder<String> wb = new WordBuilder<>();
            for (int i = 0; i < len; i++) wb.add("SESSION_ERROR");
            return wb.toWord();
        }

        @Override
        public void processQueries(Collection<? extends Query<String, Word<String>>> queries) {
            for (Query<String, Word<String>> q : queries) {
                if (!(q instanceof DefaultQuery)) continue;
                DefaultQuery<String, Word<String>> dq = (DefaultQuery<String, Word<String>>) q;

                Word<String> prefix  = dq.getPrefix();
                Word<String> suffix  = dq.getSuffix();
                Word<String> full    = prefix.concat(suffix);
                String       fullKey = wordToStr(full);

                final String qt = MatterSUL.queryType;
                final boolean isEQ = "EQ".equals(qt);

                if (capEnabled && full.size() > MAX_DEPTH) {
                    capped++;
                    if (isEQ) cappedEQ++; else cappedMQ++;
                    System.out.printf("[%s][CAP  #%04d] depth=%d > %d: %s%n",
                        qt, capped, full.size(), MAX_DEPTH, fullKey);
                    dq.answer(sessionErrorWord(suffix.size()));
                    continue;
                }

                if (cache.containsKey(fullKey)) {
                    Word<String> fullOutput = cache.get(fullKey);
                    dq.answer(fullOutput.suffix(suffix.size()));
                    hits++;
                    if (isEQ) hitsEQ++; else hitsMQ++;
                    System.out.printf("[%s][HIT  #%04d] %s  ->  %s%n",
                        qt, hits, fullKey, wordToStr(fullOutput));
                } else {
                    misses++;
                    if (isEQ) missesEQ++; else missesMQ++;

                    DefaultQuery<String, Word<String>> deviceQuery = new DefaultQuery<>(full);
                    delegate.processQueries(Collections.singletonList(deviceQuery));
                    Word<String> fullOutput = deviceQuery.getOutput();

                    boolean valid = fullOutput != null
                        && fullOutput.size() == full.size()
                        && !fullOutput.asList().contains(null)
                        && !fullOutput.asList().contains("null");
                    if (valid) {
                        cache.put(fullKey, fullOutput);
                        writeEntry(full, fullOutput);
                        dq.answer(fullOutput.suffix(suffix.size()));
                        System.out.printf("[%s][MISS #%04d] %s  ->  %s%n",
                            qt, misses, fullKey, wordToStr(fullOutput));
                    } else {
                        dq.answer(sessionErrorWord(suffix.size()));
                        System.out.printf("[%s][MISS #%04d] %s  ->  (bad/null response, answering SESSION_ERROR)%n",
                            qt, misses, fullKey);
                    }
                }
            }
        }
    }

    static String formatDuration(long ms) {
        long totalSec = ms / 1000;
        long h = totalSec / 3600;
        long m = (totalSec % 3600) / 60;
        long s = totalSec % 60;
        if (h > 0) return String.format("%dh%02dm%02ds", h, m, s);
        if (m > 0) return String.format("%dm%02ds", m, s);
        return String.format("%ds", s);
    }

    static String wordToStr(Word<String> w) {
        if (w == null || w.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < w.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(w.getSymbol(i));
        }
        return sb.toString();
    }

    static Word<String> strToWord(String s) {
        if (s == null || s.trim().isEmpty()) return Word.epsilon();
        WordBuilder<String> wb = new WordBuilder<>();
        for (String sym : s.split(",")) wb.add(sym.trim());
        return wb.toWord();
    }

    private static Alphabet<String> buildAlphabet(String phase) {
        List<String> symbols;
        switch (phase.toUpperCase()) {
            case "PASE":

                symbols = Arrays.asList(
                    "PASE_PBKDF_REQUEST",
                    "PASE_PAKE1",
                    "PASE_PAKE3",
                    "PASE_PBKDF_ZERO_RANDOM",
                    "PASE_PAKE1_DUP_TAG",
                    "PASE_PBKDF_WRONG_PASSCODE");
                break;
            case "COMMISSIONING":
                symbols = Arrays.asList(

                    "COMM_ARM_FAILSAFE",
                    "COMM_ATTESTATION_REQUEST",
                    "COMM_CERT_CHAIN_REQUEST_DAC",
                    "COMM_CERT_CHAIN_REQUEST_PAI",
                    "COMM_CSR_REQUEST",
                    "COMM_ADD_TRUSTED_ROOT_CERT",
                    "COMM_ADD_NOC",

                    "COMM_ATTEST_ZERO_NONCE",
                    "COMM_CSR_ZERO_NONCE",
                    "COMM_ADD_NOC_ZERO_IPK",
                    "COMM_ADD_NOC_DUP_NOCVALUE",
                    "COMM_ADD_NOC_DUP_ICACVALUE",

                    "COMM_DISABLE_FAILSAFE");
                break;
            case "CASE":
                symbols = Arrays.asList("CASE_SEND_SIGMA1", "CASE_SEND_SIGMA3", "CASE_ADD_FABRIC",
                                        "CASE_COUNTER_INS",
                                        "CASE_SEND_COMMISSIONING_COMPLETE");
                break;
            default:
                throw new IllegalArgumentException("Unknown phase: " + phase);
        }
        return Alphabets.fromList(symbols);
    }
}
