import { useState, useEffect, useRef } from 'react';
import CryptoJS from 'crypto-js';
import './App.css';

// ---------------------------------------------------------------------------
// 1. PUBLIC GROUP PARAMETERS (RFC 3526 2048-bit MODP Safe Prime Group)
// ---------------------------------------------------------------------------
const P_HEX = 
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
  "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
  "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
  "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
  "15728E5A8AACAA68FFFFFFFFFFFFFFFF";

const P = BigInt("0x" + P_HEX);
const Q = (P - 1n) / 2n;
const G = 4n; // Generator of the order-q subgroup (2^2 is a QR)

// ---------------------------------------------------------------------------
// 2. CRYPTOGRAPHIC UTILITY FUNCTIONS
// ---------------------------------------------------------------------------

// Modular exponentiation: (base^exponent) % modulus
function modPow(base, exponent, modulus) {
  if (modulus === 1n) return 0n;
  let result = 1n;
  base = ((base % modulus) + modulus) % modulus;
  let exp = exponent;
  while (exp > 0n) {
    if (exp % 2n === 1n) {
      result = (result * base) % modulus;
    }
    base = (base * base) % modulus;
    exp = exp / 2n;
  }
  return result;
}

// Generate cryptographically secure random BigInt below 'max' (rejection sampling)
function randomBigIntBelow(max) {
  const bitLength = max.toString(2).length;
  const byteLength = (bitLength + 7) >> 3;
  const array = new Uint8Array(byteLength);
  while (true) {
    window.crypto.getRandomValues(array);
    let hex = "";
    array.forEach(b => {
      hex += b.toString(16).padStart(2, '0');
    });
    const val = BigInt("0x" + hex);
    if (val < max && val > 0n) {
      return val;
    }
  }
}

// Fiat-Shamir challenge hash: c = H(g, y, t, context) % Q
function hashChallenge(g, y, t, contextStr) {
  const toHexBytes = (num) => {
    let hex = num.toString(16);
    if (hex.length % 2 !== 0) hex = '0' + hex;
    return hex;
  };
  
  const gHex = toHexBytes(g);
  const yHex = toHexBytes(y);
  const tHex = toHexBytes(t);
  
  let contextHex = "";
  for (let i = 0; i < contextStr.length; i++) {
    contextHex += contextStr.charCodeAt(i).toString(16).padStart(2, '0');
  }
  
  // Format: gHex + "|" + yHex + "|" + tHex + "|" + contextHex
  // ASCII hex for '|' is 7c
  const hashInputHex = gHex + "7c" + yHex + "7c" + tHex + "7c" + contextHex;
  
  const hash = CryptoJS.SHA256(CryptoJS.enc.Hex.parse(hashInputHex));
  const hashHex = hash.toString(CryptoJS.enc.Hex);
  return BigInt("0x" + hashHex) % Q;
}

// Truncated BigInt display utility
function formatBigInt(num, length = 12) {
  if (num === null || num === undefined) return "";
  const hex = num.toString(16).toUpperCase();
  if (hex.length <= length * 2) return "0x" + hex;
  return `0x${hex.slice(0, length)}...${hex.slice(-length)}`;
}

export default function App() {
  const [activeTab, setActiveTab] = useState('interactive'); // 'interactive' | 'scenarios' | 'benchmark' | 'math'
  
  // --- Sandbox/Playground States ---
  const [aliceSecretX, setAliceSecretX] = useState(null);
  const [alicePublicY, setAlicePublicY] = useState(null);
  const [mallorySecretX, setMallorySecretX] = useState(null);
  const [malloryPublicY, setMalloryPublicY] = useState(null);
  
  // Interactive mode
  const [interactiveStep, setInteractiveStep] = useState(0); // 0: KeyGen, 1: Commitment, 2: Challenge, 3: Verified
  const [sessionNonceR, setSessionNonceR] = useState('');
  const [sessionCommitmentT, setSessionCommitmentT] = useState('');
  const [sessionChallengeC, setSessionChallengeC] = useState('');
  const [sessionResponseS, setSessionResponseS] = useState('');
  const [interactiveResult, setInteractiveResult] = useState(null); // { success: boolean, logs: string[] }
  const [selectedProver, setSelectedProver] = useState('Alice'); // 'Alice' | 'Mallory' | 'Forger'
  const [selectedSecret, setSelectedSecret] = useState(''); // current active secret during proof
  const [selectedPublic, setSelectedPublic] = useState(''); // target public key to prove identity to
  
  // Non-Interactive mode (Fiat-Shamir)
  const [niContext, setNiContext] = useState('login-2026');
  const [niProof, setNiProof] = useState(null); // { commitment, challenge, response }
  const [niResult, setNiResult] = useState(null); // { success: boolean, logs: string[] }
  const [niProver, setNiProver] = useState('Alice');
  const [niTarget, setNiTarget] = useState('Alice'); // which identity is Prover proving?
  
  // --- Scenario Execution States ---
  const [terminalLogs, setTerminalLogs] = useState([]);
  const [runningScenario, setRunningScenario] = useState(null);
  const terminalBottomRef = useRef(null);

  // --- Benchmark States ---
  const [benchmarkTrials, setBenchmarkTrials] = useState(100);
  const [benchmarkRunning, setBenchmarkRunning] = useState(false);
  const [benchmarkData, setBenchmarkData] = useState(null);

  // Initialize keys on load
  useEffect(() => {
    generateNewKeys('Alice');
    generateNewKeys('Mallory');
  }, []);

  const generateNewKeys = (type) => {
    const x = randomBigIntBelow(Q);
    const y = modPow(G, x, P);
    if (type === 'Alice') {
      setAliceSecretX(x);
      setAlicePublicY(y);
      if (selectedProver === 'Alice') {
        setSelectedSecret(x.toString());
      }
      setSelectedPublic(y.toString());
    } else {
      setMallorySecretX(x);
      setMalloryPublicY(y);
      if (selectedProver === 'Mallory') {
        setSelectedSecret(x.toString());
      }
    }
  };

  // Handle identity selection change in interactive mode
  const handleProverChange = (proverType) => {
    setSelectedProver(proverType);
    resetInteractive();
    if (proverType === 'Alice') {
      setSelectedSecret(aliceSecretX ? aliceSecretX.toString() : '');
    } else if (proverType === 'Mallory') {
      setSelectedSecret(mallorySecretX ? mallorySecretX.toString() : '');
    } else {
      setSelectedSecret(''); // Guess mode (Manual entry or random response)
    }
  };

  const resetInteractive = () => {
    setInteractiveStep(0);
    setSessionNonceR('');
    setSessionCommitmentT('');
    setSessionChallengeC('');
    setSessionResponseS('');
    setInteractiveResult(null);
  };

  // Step 1: Commitment
  const runInteractiveCommitment = () => {
    let r;
    if (selectedProver === 'Forger') {
      // Forger chooses a random nonce
      r = randomBigIntBelow(Q);
    } else {
      r = randomBigIntBelow(Q);
    }
    const t = modPow(G, r, P);
    setSessionNonceR(r.toString());
    setSessionCommitmentT(t.toString());
    setInteractiveStep(1);
    setInteractiveResult({
      success: null,
      logs: [
        `[Prover Commitment] Generated random single-use nonce r = ${formatBigInt(r, 8)}`,
        `[Prover Commitment] Computed commitment t = g^r mod p = ${formatBigInt(t, 8)}`,
        `[Prover Commitment] Commitment 't' sent to Verifier.`
      ]
    });
  };

  // Step 2: Challenge
  const runInteractiveChallenge = () => {
    const c = randomBigIntBelow(Q);
    setSessionChallengeC(c.toString());
    setInteractiveStep(2);
    setInteractiveResult(prev => ({
      ...prev,
      logs: [
        ...prev.logs,
        `[Verifier Challenge] Generated cryptographically random challenge c = ${formatBigInt(c, 8)}`,
        `[Verifier Challenge] Challenge 'c' sent to Prover.`
      ]
    }));
  };

  // Step 3: Response & Verification
  const runInteractiveVerify = () => {
    const r = BigInt(sessionNonceR);
    const c = BigInt(sessionChallengeC);
    const t = BigInt(sessionCommitmentT);
    const y = BigInt(selectedPublic);

    let s;
    let logs = [...interactiveResult.logs];

    if (selectedProver === 'Forger') {
      // Forger guesses a random response s or enters one
      s = randomBigIntBelow(Q);
      logs.push(`[Prover Response] Impersonator / Forger generated a random guess response s = ${formatBigInt(s, 8)}`);
    } else {
      const x = BigInt(selectedSecret);
      s = (r + c * x) % Q;
      logs.push(`[Prover Response] Computed algebraic response s = r + c*x mod q = ${formatBigInt(s, 8)}`);
    }

    setSessionResponseS(s.toString());

    // Verifier checks LHS = g^s mod p and RHS = t * y^c mod p
    const lhs = modPow(G, s, P);
    const rhs = (t * modPow(y, c, P)) % P;
    const verified = (lhs === rhs);

    logs.push(`[Verifier Verification] Checking equation: g^s ≡ t * y^c (mod p)`);
    logs.push(`[Verifier Verification]   - Left-Hand Side (g^s mod p)  = ${formatBigInt(lhs, 6)}`);
    logs.push(`[Verifier Verification]   - Right-Hand Side (t * y^c mod p) = ${formatBigInt(rhs, 6)}`);
    logs.push(`[Verifier Verification] Result: ${verified ? "ACCEPT (Authentication Success) ✓" : "REJECT (Authentication Failed) ✗"}`);

    setInteractiveResult({
      success: verified,
      logs: logs
    });
    setInteractiveStep(3);
  };

  // Non-Interactive Proof generation
  const runNiProve = () => {
    const secret = niProver === 'Alice' ? aliceSecretX : mallorySecretX;
    const pub = niProver === 'Alice' ? alicePublicY : malloryPublicY;
    
    const r = randomBigIntBelow(Q);
    const t = modPow(G, r, P);
    const c = hashChallenge(G, pub, t, niContext);
    const s = (r + c * secret) % Q;

    setNiProof({
      commitment: t.toString(),
      challenge: c.toString(),
      response: s.toString()
    });
    setNiResult({
      success: null,
      logs: [
        `[Fiat-Shamir Prove] Generating proof locally without interactions:`,
        `   1. Generated random nonce r.`,
        `   2. Computed commitment t = g^r mod p = ${formatBigInt(t, 8)}`,
        `   3. Derived challenge c = H(g, y, t, context) mod q = ${formatBigInt(c, 8)}`,
        `   4. Computed response s = r + c * x mod q = ${formatBigInt(s, 8)}`,
        `[Fiat-Shamir Prove] Proof pack {t, c, s} generated successfully!`
      ]
    });
  };

  // Non-Interactive Proof verification
  const runNiVerify = () => {
    if (!niProof) return;
    
    const targetPub = niTarget === 'Alice' ? alicePublicY : malloryPublicY;
    const t = BigInt(niProof.commitment);
    const c = BigInt(niProof.challenge);
    const s = BigInt(niProof.response);

    // Compute expected challenge c = H(g, y, t, context)
    const expectedC = hashChallenge(G, targetPub, t, niContext);
    const challengeMatches = (expectedC === c);
    
    // Check algebra g^s = t * y^c
    const lhs = modPow(G, s, P);
    const rhs = (t * modPow(targetPub, c, P)) % P;
    const algebraMatches = (lhs === rhs);

    const verified = challengeMatches && algebraMatches;

    const logs = [
      ...niResult.logs,
      `[Fiat-Shamir Verify] Verifying non-interactive proof received:`,
      `   1. Recompute challenge expected_c = H(g, y, t, context) = ${formatBigInt(expectedC, 8)}`,
      `      - Provided challenge: ${formatBigInt(c, 8)}`,
      `      - Challenge Match: ${challengeMatches ? "SUCCESS ✓" : "FAILED ✗ (Tampered challenge or context mismatch)"}`,
      `   2. Check algebraic equation: g^s ≡ t * y^c (mod p)`,
      `      - g^s mod p: ${formatBigInt(lhs, 6)}`,
      `      - t * y^c mod p: ${formatBigInt(rhs, 6)}`,
      `      - Algebra check: ${algebraMatches ? "SUCCESS ✓" : "FAILED ✗ (Incorrect secret or modified response)"}`,
      `[Fiat-Shamir Verify] Final Result: ${verified ? "VERIFIED ✓ (Prover identified)" : "FAILED TO VERIFY ✗ (Reject proof)"}`
    ];

    setNiResult({
      success: verified,
      logs: logs
    });
  };

  // --- AUTOMATED SECURITY SCENARIOS RUNNER (experiments.py) ---
  const logToTerminal = (message) => {
    setTerminalLogs(prev => [...prev, message]);
    setTimeout(() => {
      if (terminalBottomRef.current) {
        terminalBottomRef.current.scrollIntoView({ behavior: 'smooth' });
      }
    }, 50);
  };

  const runAllScenarios = async () => {
    setTerminalLogs([]);
    const scenarios = ['correctness', 'impersonation', 'replay', 'tampering', 'zero_knowledge'];
    for (const sc of scenarios) {
      await runSingleScenario(sc, true);
    }
    logToTerminal("\n================================================================");
    logToTerminal("🥇 ALL SCENARIOS COMPLETED");
    logToTerminal("================================================================");
  };

  const runSingleScenario = async (scId, isSequential = false) => {
    if (!isSequential) setTerminalLogs([]);
    setRunningScenario(scId);

    const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

    if (scId === 'correctness') {
      logToTerminal("\n================================================================");
      logToTerminal("SCENARIO 1  Correctness  (honest user must be accepted)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Generating identity keys for Alice...");
      const aliceKeys = { secret: aliceSecretX, public: alicePublicY };
      logToTerminal(`    - Alice Secret x: ${formatBigInt(aliceKeys.secret, 8)}`);
      logToTerminal(`    - Alice Public y: ${formatBigInt(aliceKeys.public, 8)}`);
      await delay(300);

      logToTerminal("  Running interactive Schnorr session with Alice...");
      // Commitment
      const r = randomBigIntBelow(Q);
      const t = modPow(G, r, P);
      // Challenge
      const c = randomBigIntBelow(Q);
      // Response
      const s = (r + c * aliceKeys.secret) % Q;
      // Verification
      const lhs = modPow(G, s, P);
      const rhs = (t * modPow(aliceKeys.public, c, P)) % P;
      const okInteractive = (lhs === rhs);
      logToTerminal(`    - Interactive session result: honest user accepted -> ${okInteractive ? "True" : "False"}`);
      await delay(300);

      logToTerminal("  Generating non-interactive Fiat-Shamir proof with context 'login-2026'...");
      const r_ni = randomBigIntBelow(Q);
      const t_ni = modPow(G, r_ni, P);
      const c_ni = hashChallenge(G, aliceKeys.public, t_ni, "login-2026");
      const s_ni = (r_ni + c_ni * aliceKeys.secret) % Q;
      
      logToTerminal("  Verifying non-interactive proof with context 'login-2026'...");
      const expectedC = hashChallenge(G, aliceKeys.public, t_ni, "login-2026");
      const checkLHS = modPow(G, s_ni, P);
      const checkRHS = (t_ni * modPow(aliceKeys.public, expectedC, P)) % P;
      const okNI = (expectedC === c_ni && checkLHS === checkRHS);
      logToTerminal(`    - Non-interactive proof verification result: honest user accepted -> ${okNI ? "True" : "False"}`);
      
      if (okInteractive && okNI) {
        logToTerminal("  ✓ Test Correctness: PASSED");
      } else {
        logToTerminal("  ✗ Test Correctness: FAILED");
      }
    } 
    
    else if (scId === 'impersonation') {
      logToTerminal("\n================================================================");
      logToTerminal("SCENARIO 2  Soundness  (attacker without the secret key)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Alice (Target) and Mallory (Attacker) register their keys...");
      logToTerminal(`    - Alice Public Key: ${formatBigInt(alicePublicY, 8)}`);
      logToTerminal(`    - Mallory Private Key: ${formatBigInt(mallorySecretX, 8)}`);
      await delay(300);

      logToTerminal("  Mallory tries to authenticate AS Alice using her own wrong secret key...");
      const r_ni = randomBigIntBelow(Q);
      const t_ni = modPow(G, r_ni, P);
      // Mallory tries to hash with Alice's public key but signs with her own secret key
      const c_ni = hashChallenge(G, alicePublicY, t_ni, "login-2026");
      const s_ni = (r_ni + c_ni * mallorySecretX) % Q; // Mallory signs!
      
      const expectedC = hashChallenge(G, alicePublicY, t_ni, "login-2026");
      const checkLHS = modPow(G, s_ni, P);
      const checkRHS = (t_ni * modPow(alicePublicY, expectedC, P)) % P;
      const okImpersonate = (expectedC === c_ni && checkLHS === checkRHS);
      
      logToTerminal(`    - Impersonation with wrong secret accepted? -> ${okImpersonate ? "True (FAILED SECURITY)" : "False (SUCCESS)"}`);
      await delay(300);

      logToTerminal("  Mallory guesses a response 's' at random in an interactive session...");
      const proverCommit = modPow(G, randomBigIntBelow(Q), P);
      const verifierChallenge = randomBigIntBelow(Q);
      const randomGuessS = randomBigIntBelow(Q); // Random s guess
      
      const guessLHS = modPow(G, randomGuessS, P);
      const guessRHS = (proverCommit * modPow(alicePublicY, verifierChallenge, P)) % P;
      const okGuess = (guessLHS === guessRHS);
      logToTerminal(`    - Random-response forgery accepted? -> ${okGuess ? "True (FAILED SECURITY)" : "False (SUCCESS)"}`);

      if (!okImpersonate && !okGuess) {
        logToTerminal("  ✓ Test Soundness: PASSED (Attacker blocked)");
      } else {
        logToTerminal("  ✗ Test Soundness: FAILED (Attacker breached)");
      }
    } 
    
    else if (scId === 'replay') {
      logToTerminal("\n================================================================");
      logToTerminal("SCENARIO 3  Replay resistance  (context / nonce binding)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Alice signs proof for session A (context: 'session-AAA')...");
      const r_ni = randomBigIntBelow(Q);
      const t_ni = modPow(G, r_ni, P);
      const c_ni = hashChallenge(G, alicePublicY, t_ni, "session-AAA");
      const s_ni = (r_ni + c_ni * aliceSecretX) % Q;
      
      logToTerminal("  Mallory intercepting and replaying Alice's proof against session B (context: 'session-BBB')...");
      const expectedC_B = hashChallenge(G, alicePublicY, t_ni, "session-BBB");
      // Server checks if provided c_ni is equal to expectedC_B AND equation holds
      const checkLHS = modPow(G, s_ni, P);
      const checkRHS = (t_ni * modPow(alicePublicY, c_ni, P)) % P; // Alice's old challenge
      const replayOK = (expectedC_B === c_ni && checkLHS === checkRHS);
      logToTerminal(`    - Proof from session A accepted in session B? -> ${replayOK ? "True (FAILED SECURITY)" : "False (SUCCESS)"}`);
      await delay(300);

      logToTerminal("  Verifier verifies the same proof in its original session A (context: 'session-AAA')...");
      const expectedC_A = hashChallenge(G, alicePublicY, t_ni, "session-AAA");
      const sameOK = (expectedC_A === c_ni && checkLHS === (t_ni * modPow(alicePublicY, expectedC_A, P)) % P);
      logToTerminal(`    - Same proof accepted in its own session?     -> ${sameOK ? "True (SUCCESS)" : "False (FAILED)"}`);

      if (!replayOK && sameOK) {
        logToTerminal("  ✓ Test Replay Resistance: PASSED");
      } else {
        logToTerminal("  ✗ Test Replay Resistance: FAILED");
      }
    } 
    
    else if (scId === 'tampering') {
      logToTerminal("\n================================================================");
      logToTerminal("SCENARIO 4  Tamper resistance  (modified proof fields)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Alice generates a valid non-interactive proof with context 'login'...");
      const r = randomBigIntBelow(Q);
      const t = modPow(G, r, P);
      const c = hashChallenge(G, alicePublicY, t, "login");
      const s = (r + c * aliceSecretX) % Q;
      logToTerminal(`    - Valid Proof: { t: ${formatBigInt(t, 4)}, c: ${formatBigInt(c, 4)}, s: ${formatBigInt(s, 4)} }`);
      await delay(300);

      logToTerminal("  Test 4.1: Tampering response s' = s + 1 mod q...");
      const badS = (s + 1n) % Q;
      const r1 = (hashChallenge(G, alicePublicY, t, "login") === c) && (modPow(G, badS, P) === (t * modPow(alicePublicY, c, P)) % P);
      logToTerminal(`    - Tampered response accepted?                  -> ${r1 ? "True" : "False"}`);
      await delay(200);

      logToTerminal("  Test 4.2: Tampering commitment t' = t + 1 mod p...");
      const badT = (t + 1n) % P;
      const expectedC_badT = hashChallenge(G, alicePublicY, badT, "login");
      const r2 = (expectedC_badT === c) && (modPow(G, s, P) === (badT * modPow(alicePublicY, c, P)) % P);
      logToTerminal(`    - Tampered commitment accepted?                -> ${r2 ? "True" : "False"}`);
      await delay(200);

      logToTerminal("  Test 4.3: Tampering challenge c' = c + 1 mod q...");
      const badC = (c + 1n) % Q;
      const r3 = (hashChallenge(G, alicePublicY, t, "login") === badC) && (modPow(G, s, P) === (t * modPow(alicePublicY, badC, P)) % P);
      logToTerminal(`    - Tampered challenge accepted?                 -> ${r3 ? "True" : "False"}`);

      if (!r1 && !r2 && !r3) {
        logToTerminal("  ✓ Test Tamper Resistance: PASSED");
      } else {
        logToTerminal("  ✗ Test Tamper Resistance: FAILED");
      }
    } 
    
    else if (scId === 'zero_knowledge') {
      logToTerminal("\n================================================================");
      logToTerminal("SCENARIO 5  Zero-knowledge  (simulated transcripts verify)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Simulator is run WITHOUT the secret key x.");
      logToTerminal("  Targeting Alice's Public Key y = " + formatBigInt(alicePublicY, 12));
      logToTerminal("  Generating transcripts {t_sim, c_sim, s_sim} by choosing random c, s first...");
      await delay(300);

      let passed = 0;
      const trials = 100;
      logToTerminal(`  Running ${trials} simulation tests...`);
      
      for (let i = 0; i < trials; i++) {
        // Choose random c, s
        const c_sim = randomBigIntBelow(Q);
        const s_sim = randomBigIntBelow(Q);
        // Compute t_sim = g^s * y^(-c) mod p
        // In QR subgroup of prime order q, y^(-c) = y^(q-c) mod p
        const y_inv_c = modPow(alicePublicY, Q - c_sim, P);
        const t_sim = (modPow(G, s_sim, P) * y_inv_c) % P;

        // Verify equation: g^s == t * y^c mod p
        const lhs = modPow(G, s_sim, P);
        const rhs = (t_sim * modPow(alicePublicY, c_sim, P)) % P;
        if (lhs === rhs) {
          passed++;
        }
      }

      logToTerminal(`    - Simulated transcripts (no secret) verifying: ${passed}/${trials}`);
      logToTerminal("    -> A transcript indistinguishable from a real one can be");
      logToTerminal("       produced without x; therefore real transcripts leak no x.");

      if (passed === trials) {
        logToTerminal("  ✓ Zero-Knowledge simulator validation: PASSED");
      } else {
        logToTerminal("  ✗ Zero-Knowledge simulator validation: FAILED");
      }
    }

    setRunningScenario(null);
  };

  // --- PERFORMANCE BENCHMARKS (Scenario 6) ---
  const runBenchmarks = async () => {
    setBenchmarkRunning(true);
    setBenchmarkData(null);
    
    // Allow UI to update
    await new Promise(r => setTimeout(r, 100));

    try {
      const trials = parseInt(benchmarkTrials);
      const aliceKeys = { secret: aliceSecretX, public: alicePublicY };
      
      // 1. Keygen benchmark
      const startKeygen = performance.now();
      for (let i = 0; i < trials; i++) {
        const x = randomBigIntBelow(Q);
        modPow(G, x, P);
      }
      const timeKeygen = (performance.now() - startKeygen) / trials;

      // 2. Proof Generation (NI) benchmark
      const startProve = performance.now();
      for (let i = 0; i < trials; i++) {
        const r = randomBigIntBelow(Q);
        const t = modPow(G, r, P);
        const c = hashChallenge(G, aliceKeys.public, t, "bench-run");
        const s = (r + c * aliceKeys.secret) % Q;
      }
      const timeProve = (performance.now() - startProve) / trials;

      // 3. Proof Verification (NI) benchmark
      // Create a sample proof to verify
      const r_sample = randomBigIntBelow(Q);
      const t_sample = modPow(G, r_sample, P);
      const c_sample = hashChallenge(G, aliceKeys.public, t_sample, "bench-run");
      const s_sample = (r_sample + c_sample * aliceKeys.secret) % Q;
      const sampleProof = { commitment: t_sample, challenge: c_sample, response: s_sample };

      const startVerify = performance.now();
      for (let i = 0; i < trials; i++) {
        const expectedC = hashChallenge(G, aliceKeys.public, sampleProof.commitment, "bench-run");
        const lhs = modPow(G, sampleProof.response, P);
        const rhs = (sampleProof.commitment * modPow(aliceKeys.public, expectedC, P)) % P;
        const _ = (expectedC === sampleProof.challenge && lhs === rhs);
      }
      const timeVerify = (performance.now() - startVerify) / trials;

      // 4. Full interactive session benchmark
      const startSession = performance.now();
      for (let i = 0; i < trials; i++) {
        // Prover commit
        const r = randomBigIntBelow(Q);
        const t = modPow(G, r, P);
        // Verifier challenge
        const c = randomBigIntBelow(Q);
        // Prover respond
        const s = (r + c * aliceKeys.secret) % Q;
        // Verifier verify
        const lhs = modPow(G, s, P);
        const rhs = (t * modPow(aliceKeys.public, c, P)) % P;
        const _ = (lhs === rhs);
      }
      const timeSession = (performance.now() - startSession) / trials;

      // Proof sizes
      const bitLenCommitment = sampleProof.commitment.toString(2).length;
      const bitLenChallenge = sampleProof.challenge.toString(2).length;
      const bitLenResponse = sampleProof.response.toString(2).length;

      const bytesCommitment = (bitLenCommitment + 7) >> 3;
      const bytesChallenge = (bitLenChallenge + 7) >> 3;
      const bytesResponse = (bitLenResponse + 7) >> 3;
      const totalProofBytes = bytesCommitment + bytesChallenge + bytesResponse;

      setBenchmarkData({
        trials: trials,
        keygenTime: timeKeygen,
        proveTime: timeProve,
        verifyTime: timeVerify,
        sessionTime: timeSession,
        commitmentBytes: bytesCommitment,
        challengeBytes: bytesChallenge,
        responseBytes: bytesResponse,
        totalBytes: totalProofBytes,
        modulusBits: P.toString(2).length
      });
    } catch (err) {
      console.error(err);
      alert("Benchmark error: " + err.message);
    } finally {
      setBenchmarkRunning(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-purple-500/30 selection:text-purple-200">
      
      {/* Decorative background glow effects */}
      <div className="fixed -top-40 -left-40 w-96 h-96 bg-purple-500/10 rounded-full blur-[120px] pointer-events-none"></div>
      <div className="fixed top-1/2 right-0 w-[500px] h-[500px] bg-indigo-500/5 rounded-full blur-[150px] pointer-events-none"></div>
      <div className="fixed -bottom-40 left-1/3 w-96 h-96 bg-emerald-500/5 rounded-full blur-[120px] pointer-events-none"></div>

      {/* HEADER SECTION */}
      <header className="max-w-7xl mx-auto pt-12 pb-8 px-4 md:px-8 border-b border-slate-800">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2">
            <div className="inline-flex items-center gap-2 bg-purple-500/10 border border-purple-500/30 px-3 py-1 rounded-full">
              <span className="w-2.5 h-2.5 rounded-full bg-purple-400 animate-pulse"></span>
              <span className="text-[10px] font-black uppercase tracking-widest text-purple-400">Schnorr Identification Suite</span>
            </div>
            <h1 className="text-4xl md:text-5xl font-black tracking-tight bg-clip-text text-transparent bg-gradient-to-r from-purple-400 via-indigo-200 to-sky-400">
              Zero-Knowledge Proof Lab
            </h1>
            <p className="text-slate-400 font-medium text-sm md:text-base max-w-3xl">
              Mô phỏng trực quan & kiểm tra các kịch bản bảo mật của Giao thức xác thực không tiết lộ tri thức (Schnorr ZKP) trên nhóm MODP 2048-bit tiêu chuẩn.
            </p>
          </div>
          <div className="flex-shrink-0 flex items-center gap-4 bg-slate-900/80 backdrop-blur px-5 py-4 rounded-3xl border border-slate-800">
            <div className="text-right">
              <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">SUBGROUP MODULUS SIZE</p>
              <p className="text-base font-black text-slate-200">2048 Bits (Safe Prime)</p>
            </div>
            <div className="w-px h-8 bg-slate-800"></div>
            <div>
              <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">SUBGROUP GENERATOR</p>
              <p className="text-base font-black text-purple-400">g = 4</p>
            </div>
          </div>
        </div>
        
        {/* Navigation Tabs */}
        <div className="flex flex-wrap gap-2 mt-8">
          <button
            onClick={() => setActiveTab('interactive')}
            className={`px-6 py-3 rounded-2xl text-xs font-black uppercase tracking-widest transition-all ${
              activeTab === 'interactive' 
                ? 'bg-purple-600 text-white shadow-lg shadow-purple-600/20' 
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
            }`}
          >
            🔬 Sandbox & Playgrounds
          </button>
          <button
            onClick={() => setActiveTab('scenarios')}
            className={`px-6 py-3 rounded-2xl text-xs font-black uppercase tracking-widest transition-all ${
              activeTab === 'scenarios' 
                ? 'bg-purple-600 text-white shadow-lg shadow-purple-600/20' 
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
            }`}
          >
            🧪 Automated Scenarios
          </button>
          <button
            onClick={() => setActiveTab('benchmark')}
            className={`px-6 py-3 rounded-2xl text-xs font-black uppercase tracking-widest transition-all ${
              activeTab === 'benchmark' 
                ? 'bg-purple-600 text-white shadow-lg shadow-purple-600/20' 
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
            }`}
          >
            📊 Performance Benchmarks
          </button>
          <button
            onClick={() => setActiveTab('math')}
            className={`px-6 py-3 rounded-2xl text-xs font-black uppercase tracking-widest transition-all ${
              activeTab === 'math' 
                ? 'bg-purple-600 text-white shadow-lg shadow-purple-600/20' 
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
            }`}
          >
            📚 Cryptographic Math
          </button>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 md:px-8 py-8">
        
        {/* TAB 1: SANDBOX & PLAYGROUNDS */}
        {activeTab === 'interactive' && (
          <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-300">
            
            {/* KEY GENERATION SYSTEM */}
            <div className="bg-slate-900/50 backdrop-blur-md p-6 md:p-8 rounded-[2rem] border border-slate-800 shadow-xl">
              <div className="flex flex-col lg:flex-row justify-between items-start lg:items-center gap-6 mb-6">
                <div>
                  <h2 className="text-xl font-black text-slate-200 uppercase tracking-tight">Cấu hình Cặp khóa Nhận dạng (Identity Keypairs)</h2>
                  <p className="text-xs text-slate-400 font-medium mt-1">
                    Hệ thống sinh khóa ngẫu nhiên trong đó khóa bí mật x ∈ [1, q-1] và khóa công khai y = g^x mod p.
                  </p>
                </div>
                <div className="flex gap-3">
                  <button
                    onClick={() => generateNewKeys('Alice')}
                    className="px-4 py-2 text-xs font-black uppercase tracking-wider bg-purple-600/20 hover:bg-purple-600 text-purple-200 hover:text-white rounded-xl border border-purple-500/30 transition-all active:scale-95"
                  >
                    🔄 Khóa Alice
                  </button>
                  <button
                    onClick={() => generateNewKeys('Mallory')}
                    className="px-4 py-2 text-xs font-black uppercase tracking-wider bg-rose-600/20 hover:bg-rose-600 text-rose-200 hover:text-white rounded-xl border border-rose-500/30 transition-all active:scale-95"
                  >
                    🔄 Khóa Mallory
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-6 border-t border-slate-800">
                {/* Alice Key Card */}
                <div className="bg-slate-950/80 p-5 rounded-2xl border border-purple-500/20 shadow-inner">
                  <div className="flex items-center gap-2 mb-4">
                    <span className="w-2.5 h-2.5 rounded-full bg-purple-500"></span>
                    <span className="text-xs font-black uppercase tracking-widest text-purple-400">Alice (Honest Prover) Keys</span>
                  </div>
                  <div className="space-y-3 font-mono text-xs">
                    <div>
                      <p className="text-[10px] text-slate-500 font-bold uppercase tracking-wider mb-1">Secret Key x (Private)</p>
                      <input
                        type="password"
                        readOnly
                        value={aliceSecretX ? aliceSecretX.toString() : ""}
                        className="w-full bg-slate-900 border border-slate-800 text-slate-300 font-bold px-3 py-2 rounded-lg"
                      />
                    </div>
                    <div>
                      <p className="text-[10px] text-slate-500 font-bold uppercase tracking-wider mb-1">Public Key y = g^x mod p (Registered with server)</p>
                      <p className="bg-slate-900 border border-slate-800 text-purple-300 font-bold px-3 py-2 rounded-lg truncate select-all">
                        {alicePublicY ? formatBigInt(alicePublicY, 20) : "Đang tạo..."}
                      </p>
                    </div>
                  </div>
                </div>

                {/* Mallory Key Card */}
                <div className="bg-slate-950/80 p-5 rounded-2xl border border-rose-500/20 shadow-inner">
                  <div className="flex items-center gap-2 mb-4">
                    <span className="w-2.5 h-2.5 rounded-full bg-rose-500"></span>
                    <span className="text-xs font-black uppercase tracking-widest text-rose-400">Mallory (Attacker / Impersonator) Keys</span>
                  </div>
                  <div className="space-y-3 font-mono text-xs">
                    <div>
                      <p className="text-[10px] text-slate-500 font-bold uppercase tracking-wider mb-1">Secret Key x_M (Private)</p>
                      <input
                        type="password"
                        readOnly
                        value={mallorySecretX ? mallorySecretX.toString() : ""}
                        className="w-full bg-slate-900 border border-slate-800 text-slate-300 font-bold px-3 py-2 rounded-lg"
                      />
                    </div>
                    <div>
                      <p className="text-[10px] text-slate-500 font-bold uppercase tracking-wider mb-1">Public Key y_M (Registered with server)</p>
                      <p className="bg-slate-900 border border-slate-800 text-rose-300 font-bold px-3 py-2 rounded-lg truncate select-all">
                        {malloryPublicY ? formatBigInt(malloryPublicY, 20) : "Đang tạo..."}
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* PROTOCOL SIMULATORS */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
              
              {/* INTERACTIVE MODE (3-MOVE) */}
              <div className="bg-slate-900/50 backdrop-blur-md p-6 md:p-8 rounded-[2rem] border border-slate-800 shadow-xl flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between border-b border-slate-800 pb-4 mb-6">
                    <div>
                      <h3 className="text-lg font-black text-slate-200 uppercase tracking-tight">💬 Giao thức tương tác (3-Move Sigma)</h3>
                      <p className="text-xs text-slate-500">Cam kết (Prover) → Thách thức (Verifier) → Phản hồi (Prover) → Xác minh (Verifier)</p>
                    </div>
                    <button
                      onClick={resetInteractive}
                      className="text-[10px] font-bold text-purple-400 hover:text-purple-300 uppercase tracking-widest"
                    >
                      Đặt lại
                    </button>
                  </div>

                  {/* Simulator Setup Config */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mb-6">
                    <div>
                      <label className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block mb-1">Prover đóng vai</label>
                      <select
                        value={selectedProver}
                        onChange={(e) => handleProverChange(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 text-xs text-slate-300 font-bold rounded-xl px-3 py-2.5 outline-none focus:border-purple-500"
                      >
                        <option value="Alice">Alice (Trung thực - Có x)</option>
                        <option value="Mallory">Mallory (Có x_M, cố mạo danh Alice)</option>
                        <option value="Forger">Mallory đoán mò (Không có x)</option>
                      </select>
                    </div>
                    <div>
                      <label className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block mb-1">Mục tiêu chứng minh với Verifier</label>
                      <select
                        value={selectedPublic}
                        onChange={(e) => {
                          setSelectedPublic(e.target.value);
                          resetInteractive();
                        }}
                        className="w-full bg-slate-950 border border-slate-800 text-xs text-slate-300 font-bold rounded-xl px-3 py-2.5 outline-none focus:border-purple-500"
                      >
                        <option value={alicePublicY ? alicePublicY.toString() : ""}>Identity: Alice (y_Alice)</option>
                        <option value={malloryPublicY ? malloryPublicY.toString() : ""}>Identity: Mallory (y_Mallory)</option>
                      </select>
                    </div>
                  </div>

                  {/* Step controls */}
                  <div className="space-y-4">
                    {/* Step 1 control */}
                    <div className={`p-4 rounded-xl border transition-all ${
                      interactiveStep === 0 
                        ? 'border-purple-500/40 bg-purple-500/5' 
                        : 'border-slate-800 bg-slate-950/20'
                    }`}>
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-xs font-black uppercase text-slate-400">Bước 1: Cam kết (Prover Commitment)</span>
                        {interactiveStep > 0 && <span className="text-[10px] font-bold text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded">Hoàn thành ✓</span>}
                      </div>
                      <p className="text-[11px] text-slate-500 mb-3">Prover chọn r ngẫu nhiên và gửi t = g^r mod p để làm cam kết bảo mật.</p>
                      {interactiveStep === 0 && (
                        <button
                          onClick={runInteractiveCommitment}
                          className="w-full py-2 bg-purple-600 hover:bg-purple-700 text-white rounded-lg text-xs font-black uppercase tracking-wider transition-all"
                        >
                          Tạo cam kết (Commit)
                        </button>
                      )}
                      {interactiveStep > 0 && (
                        <div className="grid grid-cols-2 gap-4 font-mono text-[10px] bg-slate-950 p-2.5 rounded-lg">
                          <div className="truncate"><span className="text-slate-500">r:</span> <span className="text-purple-300">{formatBigInt(BigInt(sessionNonceR), 6)}</span></div>
                          <div className="truncate"><span className="text-slate-500">t:</span> <span className="text-slate-300">{formatBigInt(BigInt(sessionCommitmentT), 6)}</span></div>
                        </div>
                      )}
                    </div>

                    {/* Step 2 control */}
                    <div className={`p-4 rounded-xl border transition-all ${
                      interactiveStep === 1 
                        ? 'border-purple-500/40 bg-purple-500/5' 
                        : 'border-slate-800 bg-slate-950/20 opacity-50'
                    }`}>
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-xs font-black uppercase text-slate-400">Bước 2: Thách thức (Verifier Challenge)</span>
                        {interactiveStep > 1 && <span className="text-[10px] font-bold text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded">Hoàn thành ✓</span>}
                      </div>
                      <p className="text-[11px] text-slate-500 mb-3">Verifier gửi lại một thách thức ngẫu nhiên c ∈ [0, q-1] để Prover phản hồi.</p>
                      {interactiveStep === 1 && (
                        <button
                          onClick={runInteractiveChallenge}
                          className="w-full py-2 bg-purple-600 hover:bg-purple-700 text-white rounded-lg text-xs font-black uppercase tracking-wider transition-all"
                        >
                          Gửi thách thức (Challenge)
                        </button>
                      )}
                      {interactiveStep > 1 && (
                        <div className="font-mono text-[10px] bg-slate-950 p-2.5 rounded-lg truncate">
                          <span className="text-slate-500">Challenge c:</span> <span className="text-indigo-300">{formatBigInt(BigInt(sessionChallengeC), 12)}</span>
                        </div>
                      )}
                    </div>

                    {/* Step 3 control */}
                    <div className={`p-4 rounded-xl border transition-all ${
                      interactiveStep === 2 
                        ? 'border-purple-500/40 bg-purple-500/5' 
                        : 'border-slate-800 bg-slate-950/20 opacity-50'
                    }`}>
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-xs font-black uppercase text-slate-400">Bước 3: Phản hồi & Xác minh</span>
                        {interactiveStep > 2 && <span className="text-[10px] font-bold text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded">Hoàn thành ✓</span>}
                      </div>
                      <p className="text-[11px] text-slate-500 mb-3">Prover tính s = (r + c*x) mod q và gửi cho Verifier kiểm chứng g^s ≡ t * y^c mod p.</p>
                      {interactiveStep === 2 && (
                        <button
                          onClick={runInteractiveVerify}
                          className="w-full py-2 bg-purple-600 hover:bg-purple-700 text-white rounded-lg text-xs font-black uppercase tracking-wider transition-all"
                        >
                          Tính phản hồi & Xác minh
                        </button>
                      )}
                      {interactiveStep > 2 && (
                        <div className="font-mono text-[10px] bg-slate-950 p-2.5 rounded-lg truncate">
                          <span className="text-slate-500">Response s:</span> <span className="text-sky-300">{formatBigInt(BigInt(sessionResponseS), 12)}</span>
                        </div>
                      )}
                    </div>
                  </div>
                </div>

                {/* Interactive Log Output */}
                {interactiveResult && (
                  <div className="mt-6 bg-slate-950 p-4 rounded-2xl border border-slate-800 font-mono text-[10px] space-y-1">
                    <div className="flex items-center justify-between border-b border-slate-800 pb-2 mb-2">
                      <span className="font-bold text-slate-500 uppercase tracking-wider">Session Timeline log</span>
                      {interactiveResult.success !== null && (
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${
                          interactiveResult.success 
                            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30' 
                            : 'bg-rose-500/15 text-rose-400 border border-rose-500/30'
                        }`}>
                          {interactiveResult.success ? "VERIFIED (Success)" : "FAILED (Reject)"}
                        </span>
                      )}
                    </div>
                    <div className="max-h-40 overflow-y-auto space-y-1.5 custom-scrollbar pr-1">
                      {interactiveResult.logs.map((logLine, idx) => (
                        <div key={idx} className={logLine.includes("Result:") ? (interactiveResult.success ? "text-emerald-400 font-bold" : "text-rose-400 font-bold") : "text-slate-300"}>
                          {logLine}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* NON-INTERACTIVE MODE (FIAT-SHAMIR) */}
              <div className="bg-slate-900/50 backdrop-blur-md p-6 md:p-8 rounded-[2rem] border border-slate-800 shadow-xl flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between border-b border-slate-800 pb-4 mb-6">
                    <div>
                      <h3 className="text-lg font-black text-slate-200 uppercase tracking-tight">⚡ Biến đổi phi tương tác (Fiat-Shamir)</h3>
                      <p className="text-xs text-slate-500">Thay thế tương tác bằng băm mật mã: c = H(g, y, t, context) mod q</p>
                    </div>
                    <button
                      onClick={() => {
                        setNiProof(null);
                        setNiResult(null);
                      }}
                      className="text-[10px] font-bold text-purple-400 hover:text-purple-300 uppercase tracking-widest"
                    >
                      Đặt lại
                    </button>
                  </div>

                  {/* Simulator Setup Config */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mb-6">
                    <div>
                      <label className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block mb-1">Người chứng minh (Prover)</label>
                      <select
                        value={niProver}
                        onChange={(e) => {
                          setNiProver(e.target.value);
                          setNiProof(null);
                          setNiResult(null);
                        }}
                        className="w-full bg-slate-950 border border-slate-800 text-xs text-slate-300 font-bold rounded-xl px-3 py-2.5 outline-none focus:border-purple-500"
                      >
                        <option value="Alice">Alice (Trung thực - Có x_Alice)</option>
                        <option value="Mallory">Mallory (Kẻ tấn công - Có x_Mallory)</option>
                      </select>
                    </div>
                    <div>
                      <label className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block mb-1">Mục tiêu giả mạo danh tính</label>
                      <select
                        value={niTarget}
                        onChange={(e) => {
                          setNiTarget(e.target.value);
                          setNiProof(null);
                          setNiResult(null);
                        }}
                        className="w-full bg-slate-950 border border-slate-800 text-xs text-slate-300 font-bold rounded-xl px-3 py-2.5 outline-none focus:border-purple-500"
                      >
                        <option value="Alice">Chứng minh tôi là Alice (y_Alice)</option>
                        <option value="Mallory">Chứng minh tôi là Mallory (y_Mallory)</option>
                      </select>
                    </div>
                  </div>

                  <div className="space-y-4">
                    {/* Context field */}
                    <div className="space-y-2">
                      <label className="text-[10px] font-bold text-slate-500 uppercase tracking-widest pl-1">Ngữ cảnh xác thực (Context string)</label>
                      <input
                        type="text"
                        value={niContext}
                        onChange={(e) => {
                          setNiContext(e.target.value);
                          setNiProof(null);
                          setNiResult(null);
                        }}
                        className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-xs font-mono text-slate-200 outline-none focus:border-purple-500"
                        placeholder="Nhập chuỗi ngữ cảnh như login-2026, session-id..."
                      />
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      <button
                        onClick={runNiProve}
                        className="py-3 bg-purple-600 hover:bg-purple-700 text-white rounded-xl text-xs font-black uppercase tracking-wider transition-all"
                      >
                        1. Sinh Proof {`{t, c, s}`}
                      </button>
                      <button
                        onClick={runNiVerify}
                        disabled={!niProof}
                        className="py-3 bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white rounded-xl text-xs font-black uppercase tracking-wider transition-all"
                      >
                        2. Server Xác minh Proof
                      </button>
                    </div>

                    {/* NI Proof Details */}
                    {niProof && (
                      <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-2 font-mono text-[10px]">
                        <p className="text-[9px] text-slate-500 font-black uppercase tracking-wider border-b border-slate-800 pb-1 mb-1">Gói Bằng chứng phi tương tác</p>
                        <div className="truncate"><span className="text-slate-500">t (Commitment):</span> <span className="text-slate-300">{formatBigInt(BigInt(niProof.commitment), 16)}</span></div>
                        <div className="truncate"><span className="text-slate-500">c (Challenge Hash):</span> <span className="text-indigo-400 font-bold">{formatBigInt(BigInt(niProof.challenge), 16)}</span></div>
                        <div className="truncate"><span className="text-slate-500">s (Response Signature):</span> <span className="text-sky-300">{formatBigInt(BigInt(niProof.response), 16)}</span></div>
                      </div>
                    )}
                  </div>
                </div>

                {/* NI Log Output */}
                {niResult && (
                  <div className="mt-6 bg-slate-950 p-4 rounded-2xl border border-slate-800 font-mono text-[10px] space-y-1">
                    <div className="flex items-center justify-between border-b border-slate-800 pb-2 mb-2">
                      <span className="font-bold text-slate-500 uppercase tracking-wider">Fiat-Shamir verification log</span>
                      {niResult.success !== null && (
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${
                          niResult.success 
                            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30' 
                            : 'bg-rose-500/15 text-rose-400 border border-rose-500/30'
                        }`}>
                          {niResult.success ? "VERIFIED ✓" : "REJECTED ✗"}
                        </span>
                      )}
                    </div>
                    <div className="max-h-40 overflow-y-auto space-y-1.5 custom-scrollbar pr-1">
                      {niResult.logs.map((logLine, idx) => (
                        <div key={idx} className={logLine.includes("Final Result:") ? (niResult.success ? "text-emerald-400 font-bold" : "text-rose-400 font-bold") : "text-slate-300"}>
                          {logLine}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

            </div>

          </div>
        )}

        {/* TAB 2: AUTOMATED SECURITY SCENARIOS */}
        {activeTab === 'scenarios' && (
          <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-300">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
              
              {/* Scenario selector cards */}
              <div className="lg:col-span-1 space-y-4">
                <div className="bg-slate-900/50 backdrop-blur-md p-6 rounded-[2rem] border border-slate-800 shadow-xl">
                  <h3 className="text-base font-black text-slate-200 uppercase tracking-wider mb-6 border-b border-slate-800 pb-3">
                    Kịch bản An toàn Mật mã (Security Scenarios)
                  </h3>
                  
                  <div className="space-y-3">
                    {/* Run All Button */}
                    <button
                      onClick={runAllScenarios}
                      disabled={runningScenario !== null}
                      className="w-full py-3 bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-700 hover:to-indigo-700 text-white rounded-xl text-xs font-black uppercase tracking-widest transition-all active:scale-95 disabled:opacity-40"
                    >
                      🏆 Chạy toàn bộ Kịch bản (Run All)
                    </button>
                    
                    <div className="w-full h-px bg-slate-800 my-4"></div>

                    {/* Scenario 1 */}
                    <div className="p-4 rounded-2xl bg-slate-950/40 border border-slate-800 hover:border-purple-500/30 transition-all flex flex-col justify-between gap-3">
                      <div>
                        <h4 className="text-xs font-black text-slate-200 uppercase">Kịch bản 1: Correctness</h4>
                        <p className="text-[10px] text-slate-400 font-medium mt-1">
                          Chứng minh rằng một người dùng trung thực (honest user) có khóa bí mật đúng luôn luôn được Verifier chấp nhận trong cả chế độ tương tác và phi tương tác.
                        </p>
                      </div>
                      <button
                        onClick={() => runSingleScenario('correctness')}
                        disabled={runningScenario !== null}
                        className="self-end px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-[10px] font-black uppercase text-purple-400 rounded-lg"
                      >
                        Chạy Test
                      </button>
                    </div>

                    {/* Scenario 2 */}
                    <div className="p-4 rounded-2xl bg-slate-950/40 border border-slate-800 hover:border-purple-500/30 transition-all flex flex-col justify-between gap-3">
                      <div>
                        <h4 className="text-xs font-black text-slate-200 uppercase">Kịch bản 2: Impersonation Resistance</h4>
                        <p className="text-[10px] text-slate-400 font-medium mt-1">
                          Mallory cố đăng nhập dưới danh nghĩa Alice bằng cách sử dụng khóa bí mật x_M của chính mình hoặc cố đoán phản hồi s ngẫu nhiên. Cả hai trường hợp phải bị chặn đứng (rejected).
                        </p>
                      </div>
                      <button
                        onClick={() => runSingleScenario('impersonation')}
                        disabled={runningScenario !== null}
                        className="self-end px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-[10px] font-black uppercase text-purple-400 rounded-lg"
                      >
                        Chạy Test
                      </button>
                    </div>

                    {/* Scenario 3 */}
                    <div className="p-4 rounded-2xl bg-slate-950/40 border border-slate-800 hover:border-purple-500/30 transition-all flex flex-col justify-between gap-3">
                      <div>
                        <h4 className="text-xs font-black text-slate-200 uppercase">Kịch bản 3: Replay Resistance</h4>
                        <p className="text-[10px] text-slate-400 font-medium mt-1">
                          Một bằng chứng phi tương tác hợp lệ được tạo cho phiên A (context A) sẽ bị từ chối thẳng thừng khi Mallory cố phát lại (replay) ở phiên B (context B).
                        </p>
                      </div>
                      <button
                        onClick={() => runSingleScenario('replay')}
                        disabled={runningScenario !== null}
                        className="self-end px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-[10px] font-black uppercase text-purple-400 rounded-lg"
                      >
                        Chạy Test
                      </button>
                    </div>

                    {/* Scenario 4 */}
                    <div className="p-4 rounded-2xl bg-slate-950/40 border border-slate-800 hover:border-purple-500/30 transition-all flex flex-col justify-between gap-3">
                      <div>
                        <h4 className="text-xs font-black text-slate-200 uppercase">Kịch bản 4: Tamper Resistance</h4>
                        <p className="text-[10px] text-slate-400 font-medium mt-1">
                          Bất kỳ sự thay đổi dù nhỏ nhất (cộng thêm 1) lên các trường của gói bằng chứng (Commitment t, Challenge c, hoặc Response s) đều làm bằng chứng không hợp lệ.
                        </p>
                      </div>
                      <button
                        onClick={() => runSingleScenario('tampering')}
                        disabled={runningScenario !== null}
                        className="self-end px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-[10px] font-black uppercase text-purple-400 rounded-lg"
                      >
                        Chạy Test
                      </button>
                    </div>

                    {/* Scenario 5 */}
                    <div className="p-4 rounded-2xl bg-slate-950/40 border border-slate-800 hover:border-purple-500/30 transition-all flex flex-col justify-between gap-3">
                      <div>
                        <h4 className="text-xs font-black text-slate-200 uppercase">Kịch bản 5: Zero-Knowledge (Simulator)</h4>
                        <p className="text-[10px] text-slate-400 font-medium mt-1">
                          Bộ mô phỏng (Simulator) tạo ra một hội thoại (transcript) {`{t, c, s}`} hợp lệ được Verifier chấp nhận mà không hề biết khóa bí mật x. Điều này chứng minh toán học rằng hội thoại thực không rò rỉ x.
                        </p>
                      </div>
                      <button
                        onClick={() => runSingleScenario('zero_knowledge')}
                        disabled={runningScenario !== null}
                        className="self-end px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-[10px] font-black uppercase text-purple-400 rounded-lg"
                      >
                        Chạy Test
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              {/* Terminal log panel replicating experiments.py */}
              <div className="lg:col-span-2 bg-slate-950 p-6 rounded-[2rem] border border-slate-800 shadow-2xl flex flex-col h-[650px] relative overflow-hidden">
                <div className="absolute top-0 right-0 w-32 h-32 bg-purple-500/5 rounded-full blur-2xl pointer-events-none"></div>
                <div className="flex items-center justify-between border-b border-white/10 pb-4 mb-4">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse"></span>
                    <h4 className="text-xs font-black uppercase tracking-widest text-slate-400">Terminal Output (Bản in mô phỏng kết quả)</h4>
                  </div>
                  {runningScenario && (
                    <div className="flex items-center gap-1.5">
                      <svg className="animate-spin h-3.5 w-3.5 text-purple-400" viewBox="0 0 24 24">
                        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none"></circle>
                        <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                      </svg>
                      <span className="text-[9px] text-purple-400 uppercase tracking-wider font-bold">Testing...</span>
                    </div>
                  )}
                </div>

                <div className="flex-1 overflow-y-auto pr-2 space-y-1.5 font-mono text-xs text-sky-300 leading-relaxed custom-scrollbar selection:bg-sky-500/35">
                  {terminalLogs.length === 0 ? (
                    <div className="h-full flex flex-col items-center justify-center opacity-30 text-center space-y-2">
                      <span className="text-3xl">💻</span>
                      <p className="text-[10px] font-black uppercase tracking-widest text-slate-500">Đang chờ kích hoạt kịch bản thử nghiệm...</p>
                    </div>
                  ) : (
                    terminalLogs.map((logLine, idx) => (
                      <div key={idx} className={`whitespace-pre-wrap ${
                        logLine.includes("PASSED") 
                          ? "text-emerald-400 font-bold" 
                          : logLine.includes("FAILED")
                            ? "text-rose-400 font-bold" 
                            : logLine.startsWith("==") 
                              ? "text-purple-400 font-bold"
                              : "text-slate-300"
                      }`}>
                        {logLine}
                      </div>
                    ))
                  )}
                  <div ref={terminalBottomRef} />
                </div>

                {terminalLogs.length > 0 && (
                  <div className="mt-4 pt-3 border-t border-white/5 flex justify-end">
                    <button
                      onClick={() => setTerminalLogs([])}
                      className="text-[9px] text-purple-400 hover:text-purple-300 uppercase font-black tracking-widest"
                    >
                      Xóa Terminal
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: PERFORMANCE BENCHMARK */}
        {activeTab === 'benchmark' && (
          <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-300">
            <div className="bg-slate-900/50 backdrop-blur-md p-6 md:p-8 rounded-[2rem] border border-slate-800 shadow-xl">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 mb-8 pb-6 border-b border-slate-800">
                <div>
                  <h3 className="text-lg font-black text-slate-200 uppercase tracking-tight">📊 Hiệu năng & Quy mô Bằng chứng (Benchmark Suite)</h3>
                  <p className="text-xs text-slate-500">Đo lường thời gian thực hiện trung bình của các giai đoạn mật mã tính bằng mili-giây (ms).</p>
                </div>
                <div className="flex items-center gap-4">
                  <div className="flex items-center gap-2">
                    <label className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Số lần chạy (Trials)</label>
                    <input
                      type="number"
                      value={benchmarkTrials}
                      onChange={(e) => setBenchmarkTrials(Math.max(10, Math.min(1000, parseInt(e.target.value) || 100)))}
                      className="w-20 bg-slate-950 border border-slate-800 rounded-lg px-2 py-1 text-xs text-center font-bold text-purple-400 outline-none"
                    />
                  </div>
                  <button
                    onClick={runBenchmarks}
                    disabled={benchmarkRunning}
                    className="px-6 py-2.5 bg-purple-600 hover:bg-purple-700 disabled:opacity-50 text-white rounded-xl text-xs font-black uppercase tracking-wider transition-all shadow-md active:scale-95"
                  >
                    {benchmarkRunning ? "Đang xử lý..." : "Chạy Benchmark"}
                  </button>
                </div>
              </div>

              {benchmarkRunning && (
                <div className="py-20 flex flex-col items-center justify-center space-y-4">
                  <svg className="animate-spin h-10 w-10 text-purple-500" viewBox="0 0 24 24">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none"></circle>
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                  </svg>
                  <p className="text-sm font-black uppercase tracking-widest text-slate-400">Đang tính toán các phép toán modulo 2048-bit...</p>
                </div>
              )}

              {!benchmarkRunning && !benchmarkData && (
                <div className="py-20 text-center text-slate-500">
                  <span className="text-5xl block mb-4">⚡</span>
                  <p className="text-sm font-black uppercase tracking-widest">Đang chờ khởi chạy benchmark</p>
                </div>
              )}

              {benchmarkData && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 animate-in zoom-in-95 duration-300">
                  {/* Timing metrics */}
                  <div className="space-y-6">
                    <h4 className="text-sm font-black text-slate-300 uppercase tracking-wider">Thời gian thực thi trung bình ({benchmarkData.trials} vòng chạy)</h4>
                    
                    <div className="space-y-4">
                      {/* Metric 1 */}
                      <div>
                        <div className="flex justify-between text-xs font-bold text-slate-400 mb-1">
                          <span>Khởi tạo khóa (Key Generation)</span>
                          <span className="text-purple-400">{benchmarkData.keygenTime.toFixed(3)} ms</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                          <div className="h-full bg-purple-500 rounded-full" style={{ width: `${Math.min(benchmarkData.keygenTime * 5, 100)}%` }}></div>
                        </div>
                      </div>

                      {/* Metric 2 */}
                      <div>
                        <div className="flex justify-between text-xs font-bold text-slate-400 mb-1">
                          <span>Tạo bằng chứng Fiat-Shamir (Proof Generation)</span>
                          <span className="text-indigo-400">{benchmarkData.proveTime.toFixed(3)} ms</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                          <div className="h-full bg-indigo-500 rounded-full" style={{ width: `${Math.min(benchmarkData.proveTime * 5, 100)}%` }}></div>
                        </div>
                      </div>

                      {/* Metric 3 */}
                      <div>
                        <div className="flex justify-between text-xs font-bold text-slate-400 mb-1">
                          <span>Xác minh bằng chứng FS (Proof Verification)</span>
                          <span className="text-sky-400">{benchmarkData.verifyTime.toFixed(3)} ms</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                          <div className="h-full bg-sky-500 rounded-full" style={{ width: `${Math.min(benchmarkData.verifyTime * 5, 100)}%` }}></div>
                        </div>
                      </div>

                      {/* Metric 4 */}
                      <div>
                        <div className="flex justify-between text-xs font-bold text-slate-400 mb-1">
                          <span>Phiên tương tác 3 bước (Full Interactive Session)</span>
                          <span className="text-emerald-400">{benchmarkData.sessionTime.toFixed(3)} ms</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                          <div className="h-full bg-emerald-500 rounded-full" style={{ width: `${Math.min(benchmarkData.sessionTime * 5, 100)}%` }}></div>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Size metrics */}
                  <div className="bg-slate-950/80 p-6 rounded-3xl border border-slate-800 space-y-6">
                    <h4 className="text-sm font-black text-slate-300 uppercase tracking-wider">Thông số kỹ thuật của bằng chứng (NI Proof Size)</h4>
                    
                    <div className="grid grid-cols-2 gap-4 font-mono text-xs">
                      <div className="bg-slate-900 p-4 rounded-xl border border-slate-800">
                        <span className="text-[10px] text-slate-500 font-bold block mb-1">P MODULUS BIT SIZE</span>
                        <span className="text-base font-black text-slate-300">{benchmarkData.modulusBits} bits</span>
                      </div>
                      <div className="bg-slate-900 p-4 rounded-xl border border-slate-800">
                        <span className="text-[10px] text-slate-500 font-bold block mb-1">TOTAL PROOF SIZE</span>
                        <span className="text-base font-black text-purple-400">{benchmarkData.totalBytes} bytes</span>
                      </div>
                    </div>

                    <div className="space-y-3 font-mono text-[11px] text-slate-400 border-t border-slate-800 pt-4">
                      <div className="flex justify-between">
                        <span>Commitment t size:</span>
                        <span className="text-slate-300">{benchmarkData.commitmentBytes} bytes</span>
                      </div>
                      <div className="flex justify-between">
                        <span>Challenge c size:</span>
                        <span className="text-slate-300">{benchmarkData.challengeBytes} bytes</span>
                      </div>
                      <div className="flex justify-between">
                        <span>Response s size:</span>
                        <span className="text-slate-300">{benchmarkData.responseBytes} bytes</span>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 4: MATHEMATICAL/ALGORITHMIC TUTORIAL */}
        {activeTab === 'math' && (
          <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-300">
            <div className="bg-slate-900/50 backdrop-blur-md p-6 md:p-8 rounded-[2rem] border border-slate-800 shadow-xl space-y-6">
              <h3 className="text-xl font-black text-slate-200 uppercase tracking-tight border-b border-slate-800 pb-4">
                Lý thuyết & Thuật toán xác thực Schnorr ZKP
              </h3>
              
              <div className="text-slate-400 text-sm leading-relaxed space-y-4">
                <p>
                  Giao thức nhận dạng <strong>Schnorr (Schnorr, 1991)</strong> là một trong những giao thức không tiết lộ tri thức (Zero-Knowledge Proof) cơ bản và hiệu quả nhất dựa trên bài toán Lôgarit rời rạc.
                </p>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-8 my-6">
                  <div className="bg-slate-950 p-6 rounded-2xl border border-slate-800">
                    <h4 className="font-bold text-slate-200 mb-3 text-xs uppercase tracking-wider text-purple-400">1. Chế độ tương tác (Interactive 3-Move Sigma)</h4>
                    <ul className="space-y-2 list-disc pl-4 text-xs">
                      <li><strong>Thiết lập:</strong> Verifier biết khóa công khai <code className="text-slate-300">y = g^x mod p</code>. Prover biết khóa bí mật <code className="text-slate-300">x</code>.</li>
                      <li><strong>Cam kết (Commitment):</strong> Prover sinh số ngẫu nhiên <code className="text-slate-300">r</code> và gửi <code className="text-slate-300">t = g^r mod p</code>.</li>
                      <li><strong>Thách thức (Challenge):</strong> Verifier gửi một số ngẫu nhiên <code className="text-slate-300">c</code>.</li>
                      <li><strong>Phản hồi (Response):</strong> Prover tính <code className="text-slate-300">s = (r + c * x) mod q</code> và gửi cho Verifier.</li>
                      <li><strong>Xác minh (Verification):</strong> Verifier kiểm tra xem <code className="text-slate-300">g^s ≡ t * y^c mod p</code>.</li>
                    </ul>
                  </div>

                  <div className="bg-slate-950 p-6 rounded-2xl border border-slate-800">
                    <h4 className="font-bold text-slate-200 mb-3 text-xs uppercase tracking-wider text-purple-400">2. Biến đổi Fiat-Shamir (Non-Interactive)</h4>
                    <p className="text-xs mb-3">
                      Để loại bỏ 3 bước tương tác, chúng ta sử dụng biến đổi Fiat-Shamir bằng cách thay thế thách thức ngẫu nhiên của Verifier bằng giá trị băm mật mã:
                    </p>
                    <div className="bg-slate-900 p-3 rounded-lg border border-slate-800 text-[11px] font-mono text-purple-300">
                      c = SHA256(g || y || t || context) mod q
                    </div>
                    <p className="text-xs mt-3">
                      Bằng cách này, Prover có thể tự tạo ra toàn bộ gói bằng chứng <code className="text-slate-300">{`{t, c, s}`}</code> ngoại tuyến và gửi đến Verifier để xác minh trong duy nhất 1 thông điệp.
                    </p>
                  </div>
                </div>

                <h4 className="font-black text-slate-200 text-sm uppercase tracking-wider border-t border-slate-800 pt-4 mt-6">Các đặc tính an toàn mật mã học</h4>
                <ul className="list-disc pl-5 space-y-2 text-xs">
                  <li>
                    <strong>Tính đúng đắn (Completeness):</strong> Nếu Prover thực sự biết khóa bí mật <code className="text-slate-300">x</code>, phương trình xác minh sẽ luôn đúng vì:
                    <br />
                    <code className="block bg-slate-950 p-3 rounded-lg border border-slate-800 my-2 font-mono text-purple-300 text-center">
                      g^s = g^(r + cx) = g^r * (g^x)^c = t * y^c (mod p)
                    </code>
                  </li>
                  <li>
                    <strong>Tính vững chắc (Soundness):</strong> Một kẻ mạo danh không biết <code className="text-slate-300">x</code> chỉ có cơ hội đoán đúng thách thức <code className="text-slate-300">c</code> rất nhỏ (1/q, trong đó q là số nguyên tố 2047-bit). Nếu đoán sai, kẻ mạo danh không thể tính được phản hồi <code className="text-slate-300">s</code> hợp lệ.
                  </li>
                  <li>
                    <strong>Không tiết lộ tri thức (Zero-Knowledge):</strong> Cuộc đối thoại thực tế không làm rò rỉ bất kỳ thông tin nào về <code className="text-slate-300">x</code>. Điều này được chứng minh bằng việc một Bộ mô phỏng (Simulator) có thể dễ dàng tạo ra một cuộc đối thoại hợp lệ có cùng phân phối xác suất mà không cần biết <code className="text-slate-300">x</code> bằng cách chọn ngẫu nhiên <code className="text-slate-300">c, s</code> trước rồi tính <code className="text-slate-300">t = g^s * y^(-c) mod p</code>.
                  </li>
                </ul>
              </div>
            </div>
          </div>
        )}

      </main>

      {/* FOOTER */}
      <footer className="max-w-7xl mx-auto py-12 px-4 md:px-8 border-t border-slate-900 text-center text-xs text-slate-500">
        <p>© 2026 Interactive Cryptography Lab. All rights reserved.</p>
        <p className="mt-1">Môi trường thực hành Schnorr ZKP an toàn tối ưu.</p>
      </footer>

    </div>
  );
}
