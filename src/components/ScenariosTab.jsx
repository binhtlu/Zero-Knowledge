import { useState, useRef } from 'react';
import { P, Q, G, modPow, randomBigIntBelow, hashChallenge, formatBigInt } from '../cryptoUtils';

export default function ScenariosTab({
  aliceSecretX,
  alicePublicY,
  mallorySecretX,
  malloryPublicY
}) {
  const [terminalLogs, setTerminalLogs] = useState([]);
  const [runningScenario, setRunningScenario] = useState(null);
  const terminalBottomRef = useRef(null);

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

        // Yield to main thread every 5 iterations to keep UI responsive
        if (i % 5 === 0) {
          await delay(0);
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

  return (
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
  );
}
