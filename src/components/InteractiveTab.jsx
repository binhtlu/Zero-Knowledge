import { useState, useEffect } from 'react';
import { P, Q, G, modPow, randomBigIntBelow, hashChallenge, formatBigInt } from '../cryptoUtils';

export default function InteractiveTab({
  aliceSecretX,
  alicePublicY,
  mallorySecretX,
  malloryPublicY,
  generateNewKeys
}) {
  // Interactive mode states
  const [interactiveStep, setInteractiveStep] = useState(0); // 0: KeyGen, 1: Commitment, 2: Challenge, 3: Verified
  const [sessionNonceR, setSessionNonceR] = useState('');
  const [sessionCommitmentT, setSessionCommitmentT] = useState('');
  const [sessionChallengeC, setSessionChallengeC] = useState('');
  const [sessionResponseS, setSessionResponseS] = useState('');
  const [interactiveResult, setInteractiveResult] = useState(null); // { success: boolean, logs: string[] }
  const [selectedProver, setSelectedProver] = useState('Alice'); // 'Alice' | 'Mallory' | 'Forger'
  const [selectedSecret, setSelectedSecret] = useState(''); // current active secret during proof
  const [selectedPublic, setSelectedPublic] = useState(''); // target public key to prove identity to

  // Non-Interactive mode states (Fiat-Shamir)
  const [niContext, setNiContext] = useState('login-2026');
  const [niProof, setNiProof] = useState(null); // { commitment, challenge, response }
  const [niResult, setNiResult] = useState(null); // { success: boolean, logs: string[] }
  const [niProver, setNiProver] = useState('Alice');
  const [niTarget, setNiTarget] = useState('Alice'); // which identity is Prover proving?

  // Sync selectedSecret when keys change or prover change
  useEffect(() => {
    if (selectedProver === 'Alice') {
      setSelectedSecret(aliceSecretX ? aliceSecretX.toString() : '');
    } else if (selectedProver === 'Mallory') {
      setSelectedSecret(mallorySecretX ? mallorySecretX.toString() : '');
    } else {
      setSelectedSecret('');
    }
  }, [selectedProver, aliceSecretX, mallorySecretX]);

  // Set default selectedPublic when keys load/change
  useEffect(() => {
    if (alicePublicY) {
      setSelectedPublic(alicePublicY.toString());
    }
  }, [alicePublicY]);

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
    const r = randomBigIntBelow(Q);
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
      // Forger guesses a random response s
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

  return (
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
                    <div className="truncate"><span className="text-slate-500">r:</span> <span className="text-purple-300">{sessionNonceR ? formatBigInt(BigInt(sessionNonceR), 6) : ""}</span></div>
                    <div className="truncate"><span className="text-slate-500">t:</span> <span className="text-slate-300">{sessionCommitmentT ? formatBigInt(BigInt(sessionCommitmentT), 6) : ""}</span></div>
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
                    <span className="text-slate-500">Challenge c:</span> <span className="text-indigo-300">{sessionChallengeC ? formatBigInt(BigInt(sessionChallengeC), 12) : ""}</span>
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
                    <span className="text-slate-500">Response s:</span> <span className="text-sky-300">{sessionResponseS ? formatBigInt(BigInt(sessionResponseS), 12) : ""}</span>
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
                  <div className="truncate"><span className="text-slate-500">t (Commitment):</span> <span className="text-slate-300">{niProof.commitment ? formatBigInt(BigInt(niProof.commitment), 16) : ""}</span></div>
                  <div className="truncate"><span className="text-slate-500">c (Challenge Hash):</span> <span className="text-indigo-400 font-bold">{niProof.challenge ? formatBigInt(BigInt(niProof.challenge), 16) : ""}</span></div>
                  <div className="truncate"><span className="text-slate-500">s (Response Signature):</span> <span className="text-sky-300">{niProof.response ? formatBigInt(BigInt(niProof.response), 16) : ""}</span></div>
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
  );
}
