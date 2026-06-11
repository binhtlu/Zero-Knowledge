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
      logToTerminal("KỊCH BẢN 1: Tính đúng đắn (Người dùng trung thực phải được chấp nhận)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Đang tạo cặp khóa định danh cho Alice...");
      const aliceKeys = { secret: aliceSecretX, public: alicePublicY };
      logToTerminal(`    - Khóa bí mật x của Alice: ${formatBigInt(aliceKeys.secret, 8)}`);
      logToTerminal(`    - Khóa công khai y của Alice: ${formatBigInt(aliceKeys.public, 8)}`);
      await delay(300);

      logToTerminal("\n  --- Phần 1: Giao thức Schnorr Tương tác (Interactive) ---");
      // Commitment
      const r = randomBigIntBelow(Q);
      const t = modPow(G, r, P);
      logToTerminal("  [CLIENT/PHÍA CHỨNG MINH] Bước 1: Tạo cam kết (Commitment - t)");
      logToTerminal("    Công thức: t = G^r mod P");
      logToTerminal(`    Thế số: G = ${G}, r = ${formatBigInt(r, 8)}, P = ${formatBigInt(P, 8)}`);
      logToTerminal(`    Kết quả: t = ${formatBigInt(t, 12)}`);
      await delay(300);

      // Challenge
      const c = randomBigIntBelow(Q);
      logToTerminal("  [SERVER/PHÍA XÁC THỰC] Bước 2: Gửi thử thách ngẫu nhiên (Challenge - c)");
      logToTerminal(`    Kết quả: c = ${formatBigInt(c, 12)}`);
      await delay(300);

      // Response
      const s = (r + c * aliceKeys.secret) % Q;
      logToTerminal("  [CLIENT/PHÍA CHỨNG MINH] Bước 3: Tính phản hồi (Response - s)");
      logToTerminal("    Công thức: s = (r + c * x) mod Q");
      logToTerminal(`    Thế số: r = ${formatBigInt(r, 8)}, c = ${formatBigInt(c, 8)}, x = ${formatBigInt(aliceKeys.secret, 8)}, Q = ${formatBigInt(Q, 8)}`);
      logToTerminal(`    Kết quả: s = ${formatBigInt(s, 12)}`);
      await delay(300);

      // Verification
      const lhs = modPow(G, s, P);
      const rhs = (t * modPow(aliceKeys.public, c, P)) % P;
      const okInteractive = (lhs === rhs);
      logToTerminal("  [SERVER/PHÍA XÁC THỰC] Bước 4: Xác thực kiểm tra");
      logToTerminal("    Kiểm tra biểu thức: Vế Trái (LHS) == Vế Phải (RHS)");
      logToTerminal("      Vế Trái (LHS) = G^s mod P");
      logToTerminal(`        Thế số: G = ${G}, s = ${formatBigInt(s, 8)}, P = ${formatBigInt(P, 8)}`);
      logToTerminal(`        Kết quả LHS = ${formatBigInt(lhs, 12)}`);
      logToTerminal("      Vế Phải (RHS) = (t * y^c) mod P");
      logToTerminal(`        Thế số: t = ${formatBigInt(t, 8)}, y = ${formatBigInt(aliceKeys.public, 8)}, c = ${formatBigInt(c, 8)}, P = ${formatBigInt(P, 8)}`);
      logToTerminal(`        Kết quả RHS = ${formatBigInt(rhs, 12)}`);
      logToTerminal(`    Kết quả xác thực: Vế Trái == Vế Phải (${formatBigInt(lhs, 4)} === ${formatBigInt(rhs, 4)}) -> ${okInteractive ? "Đúng (ĐƯỢC CHẤP NHẬN)" : "Sai (BỊ TỪ CHỐI)"}`);
      await delay(300);

      logToTerminal("\n  --- Phần 2: Giao thức Phi tương tác Fiat-Shamir (Non-Interactive) ---");
      const r_ni = randomBigIntBelow(Q);
      const t_ni = modPow(G, r_ni, P);
      const c_ni = hashChallenge(G, aliceKeys.public, t_ni, "login-2026");
      const s_ni = (r_ni + c_ni * aliceKeys.secret) % Q;
      
      logToTerminal("  [CLIENT/PHÍA CHỨNG MINH] Tạo Bằng Chứng (Proof):");
      logToTerminal("    1. Cam kết: t_ni = G^r_ni mod P");
      logToTerminal(`       Thế số: G = ${G}, r_ni = ${formatBigInt(r_ni, 8)}`);
      logToTerminal(`       Kết quả t_ni = ${formatBigInt(t_ni, 12)}`);
      logToTerminal("    2. Thử thách: c_ni = Hash(G || y || t_ni || ngữ cảnh) mod Q");
      logToTerminal(`       Thế số: y = ${formatBigInt(aliceKeys.public, 8)}, ngữ cảnh = 'login-2026'`);
      logToTerminal(`       Kết quả c_ni = ${formatBigInt(c_ni, 12)}`);
      logToTerminal("    3. Phản hồi: s_ni = (r_ni + c_ni * x) mod Q");
      logToTerminal(`       Thế số: x = ${formatBigInt(aliceKeys.secret, 8)}`);
      logToTerminal(`       Kết quả s_ni = ${formatBigInt(s_ni, 12)}`);
      await delay(300);
      
      logToTerminal("  [SERVER/PHÍA XÁC THỰC] Xác thực Bằng Chứng:");
      const expectedC = hashChallenge(G, aliceKeys.public, t_ni, "login-2026");
      const checkLHS = modPow(G, s_ni, P);
      const checkRHS = (t_ni * modPow(aliceKeys.public, expectedC, P)) % P;
      const okNI = (expectedC === c_ni && checkLHS === checkRHS);

      logToTerminal("    1. Tính toán lại thử thách: expectedC = Hash(G || y || t_ni || ngữ cảnh) mod Q");
      logToTerminal(`       Kết quả expectedC = ${formatBigInt(expectedC, 12)}`);
      logToTerminal(`       Trùng khớp Thử thách: expectedC == c_ni (${formatBigInt(expectedC, 4)} == ${formatBigInt(c_ni, 4)}) -> ${expectedC === c_ni ? "Khớp" : "Không khớp"}`);
      logToTerminal("    2. Phương trình xác thực: Vế Trái (LHS) == Vế Phải (RHS)");
      logToTerminal(`       LHS = G^s_ni mod P = ${formatBigInt(checkLHS, 12)}`);
      logToTerminal(`       RHS = (t_ni * y^expectedC) mod P = ${formatBigInt(checkRHS, 12)}`);
      logToTerminal(`       Trùng khớp Phương trình: Vế Trái == Vế Phải (${formatBigInt(checkLHS, 4)} == ${formatBigInt(checkRHS, 4)}) -> ${checkLHS === checkRHS ? "Khớp" : "Không khớp"}`);
      logToTerminal(`    Kết quả xác thực bằng chứng phi tương tác -> ${okNI ? "Đúng (ĐƯỢC CHẤP NHẬN)" : "Sai (BỊ TỪ CHỐI)"}`);
      
      if (okInteractive && okNI) {
        logToTerminal("  ✓ Kiểm tra tính đúng đắn: THÀNH CÔNG");
      } else {
        logToTerminal("  ✗ Kiểm tra tính đúng đắn: THẤT BẠI");
      }
    } 
    
    else if (scId === 'impersonation') {
      logToTerminal("\n================================================================");
      logToTerminal("KỊCH BẢN 2: Tính vững chắc (Soundness - Kẻ tấn công không có khóa bí mật)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Alice (Mục tiêu) và Mallory (Kẻ tấn công) đăng ký khóa của họ...");
      logToTerminal(`    - Khóa công khai Alice y_Alice: ${formatBigInt(alicePublicY, 8)}`);
      logToTerminal(`    - Khóa bí mật Mallory x_Mallory: ${formatBigInt(mallorySecretX, 8)}`);
      await delay(300);

      logToTerminal("\n  --- Phần 1: Mallory cố gắng ký bằng khóa bí mật x_Mallory của chính mình ---");
      const r_ni = randomBigIntBelow(Q);
      const t_ni = modPow(G, r_ni, P);
      // Mallory cố băm với khóa công khai của Alice nhưng lại ký bằng khóa bí mật của chính mình
      const c_ni = hashChallenge(G, alicePublicY, t_ni, "login-2026");
      const s_ni = (r_ni + c_ni * mallorySecretX) % Q; // Mallory ký!
      
      const expectedC = hashChallenge(G, alicePublicY, t_ni, "login-2026");
      const checkLHS = modPow(G, s_ni, P);
      const checkRHS = (t_ni * modPow(alicePublicY, expectedC, P)) % P;
      const okImpersonate = (expectedC === c_ni && checkLHS === checkRHS);
      
      logToTerminal("  [MALLORY (Client)] Tạo bằng chứng giả mạo nhắm vào danh tính Alice:");
      logToTerminal(`    - Cam kết t_ni: ${formatBigInt(t_ni, 12)}`);
      logToTerminal(`    - Thử thách c_ni: ${formatBigInt(c_ni, 12)}`);
      logToTerminal("    - Phản hồi s_ni = (r_ni + c_ni * x_Mallory) mod Q");
      logToTerminal(`      Kết quả s_ni = ${formatBigInt(s_ni, 12)}`);
      await delay(300);

      logToTerminal("  [SERVER/PHÍA XÁC THỰC] Xác thực bằng chứng của Mallory đối với y_Alice:");
      logToTerminal(`    - expectedC = Hash(G || y_Alice || t_ni || ngữ cảnh) = ${formatBigInt(expectedC, 12)}`);
      logToTerminal(`    - LHS = G^s_ni mod P = ${formatBigInt(checkLHS, 12)}`);
      logToTerminal(`    - RHS = (t_ni * y_Alice^expectedC) mod P = ${formatBigInt(checkRHS, 12)}`);
      logToTerminal(`    - Trùng khớp Phương trình: Vế Trái == Vế Phải (${formatBigInt(checkLHS, 4)} == ${formatBigInt(checkRHS, 4)}) -> ${checkLHS === checkRHS ? "Khớp" : "Không khớp"}`);
      logToTerminal(`    Chấp nhận giả mạo danh tính? -> ${okImpersonate ? "Đúng (LỖI BẢO MẬT)" : "Sai (THÀNH CÔNG: BỊ TỪ CHỐI)"}`);
      await delay(300);

      logToTerminal("\n  --- Phần 2: Mallory đoán ngẫu nhiên giá trị phản hồi 's' ---");
      const proverCommit = modPow(G, randomBigIntBelow(Q), P);
      const verifierChallenge = randomBigIntBelow(Q);
      const randomGuessS = randomBigIntBelow(Q); // Random s guess
      
      const guessLHS = modPow(G, randomGuessS, P);
      const guessRHS = (proverCommit * modPow(alicePublicY, verifierChallenge, P)) % P;
      const okGuess = (guessLHS === guessRHS);

      logToTerminal("  [MALLORY (Client)] Đoán các giá trị ngẫu nhiên:");
      logToTerminal(`    - Cam kết t: ${formatBigInt(proverCommit, 12)}`);
      logToTerminal(`    - Phản hồi s: ${formatBigInt(randomGuessS, 12)}`);
      logToTerminal("  [SERVER/PHÍA XÁC THỰC] Thử thách & Xác thực của Server:");
      logToTerminal(`    - Thử thách c: ${formatBigInt(verifierChallenge, 12)}`);
      logToTerminal(`    - LHS = G^s mod P = ${formatBigInt(guessLHS, 12)}`);
      logToTerminal(`    - RHS = (t * y_Alice^c) mod P = ${formatBigInt(guessRHS, 12)}`);
      logToTerminal(`    - Trùng khớp Phương trình: Vế Trái == Vế Phải -> ${okGuess ? "Đúng (LỖI BẢO MẬT)" : "Sai (THÀNH CÔNG: BỊ TỪ CHỐI)"}`);

      if (!okImpersonate && !okGuess) {
        logToTerminal("  ✓ Kiểm tra tính vững chắc: THÀNH CÔNG (Đã chặn kẻ giả mạo)");
      } else {
        logToTerminal("  ✗ Kiểm tra tính vững chắc: THẤT BẠI (Lỗ hổng bảo mật)");
      }
    } 
    
    else if (scId === 'replay') {
      logToTerminal("\n================================================================");
      logToTerminal("KỊCH BẢN 3: Kháng phát lại (Ràng buộc ngữ cảnh / Nonce)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Alice ký xác nhận bằng chứng cho phiên A (ngữ cảnh: 'session-AAA')...");
      const r_ni = randomBigIntBelow(Q);
      const t_ni = modPow(G, r_ni, P);
      const c_ni = hashChallenge(G, alicePublicY, t_ni, "session-AAA");
      const s_ni = (r_ni + c_ni * aliceSecretX) % Q;
      
      logToTerminal("  [ALICE (Client)] Tạo bằng chứng cho Phiên A (ngữ cảnh = 'session-AAA'):");
      logToTerminal(`    - Bằng chứng A: { t: ${formatBigInt(t_ni, 8)}, c: ${formatBigInt(c_ni, 8)}, s: ${formatBigInt(s_ni, 8)} }`);
      await delay(300);

      logToTerminal("  Mallory chặn và phát lại bằng chứng A của Alice cho phiên B (ngữ cảnh: 'session-BBB')...");
      const expectedC_B = hashChallenge(G, alicePublicY, t_ni, "session-BBB");
      // Server kiểm tra xem c_ni gửi lên có khớp với expectedC_B hay không và phương trình xác thực có thỏa mãn không
      const checkLHS = modPow(G, s_ni, P);
      const checkRHS = (t_ni * modPow(alicePublicY, c_ni, P)) % P; // Thử thách cũ của Alice
      const replayOK = (expectedC_B === c_ni && checkLHS === checkRHS);

      logToTerminal("  [SERVER/PHÍA XÁC THỰC] Xác thực bằng chứng phát lại trong Phiên B:");
      logToTerminal("    1. Thử thách mong đợi cho Phiên B:");
      logToTerminal("       expectedC_B = Hash(G || y_Alice || t_ni || 'session-BBB') mod Q");
      logToTerminal(`       Kết quả expectedC_B = ${formatBigInt(expectedC_B, 12)}`);
      logToTerminal(`    2. Trùng khớp Thử thách: expectedC_B == c_ni (${formatBigInt(expectedC_B, 4)} == ${formatBigInt(c_ni, 4)}) -> ${expectedC_B === c_ni ? "Khớp" : "Không khớp (BỊ TỪ CHỐI)"}`);
      logToTerminal("    3. Phương trình xác thực: Vế Trái == Vế Phải");
      logToTerminal(`       LHS = G^s_ni mod P = ${formatBigInt(checkLHS, 12)}`);
      logToTerminal(`       RHS = (t_ni * y_Alice^c_ni) mod P = ${formatBigInt(checkRHS, 12)}`);
      logToTerminal(`       Trùng khớp Phương trình: Vế Trái == Vế Phải (${formatBigInt(checkLHS, 4)} == ${formatBigInt(checkRHS, 4)}) -> ${checkLHS === checkRHS ? "Khớp" : "Không khớp"}`);
      logToTerminal(`    Kết quả xác thực: Chấp nhận bằng chứng phát lại ở Phiên B? -> ${replayOK ? "Đúng (LỖI BẢO MẬT)" : "Sai (THÀNH CÔNG: BỊ TỪ CHỐI)"}`);
      await delay(300);

      logToTerminal("  Phía xác thực kiểm tra chính bằng chứng đó trong phiên gốc A (ngữ cảnh: 'session-AAA')...");
      const expectedC_A = hashChallenge(G, alicePublicY, t_ni, "session-AAA");
      const sameOK = (expectedC_A === c_ni && checkLHS === (t_ni * modPow(alicePublicY, expectedC_A, P)) % P);

      logToTerminal("  [SERVER/PHÍA XÁC THỰC] Xác thực bằng chứng trong Phiên gốc A (ngữ cảnh = 'session-AAA'):");
      logToTerminal("    1. expectedC_A = Hash(G || y_Alice || t_ni || 'session-AAA') mod Q");
      logToTerminal(`       Kết quả expectedC_A = ${formatBigInt(expectedC_A, 12)}`);
      logToTerminal(`       Trùng khớp Thử thách: expectedC_A == c_ni (${formatBigInt(expectedC_A, 4)} == ${formatBigInt(c_ni, 4)}) -> ${expectedC_A === c_ni ? "Khớp" : "Không khớp"}`);
      logToTerminal(`    Kết quả xác thực: Chấp nhận bằng chứng trong Phiên gốc A? -> ${sameOK ? "Đúng (THÀNH CÔNG)" : "Sai (THẤT BẠI)"}`);

      if (!replayOK && sameOK) {
        logToTerminal("  ✓ Kiểm tra kháng phát lại: THÀNH CÔNG");
      } else {
        logToTerminal("  ✗ Kiểm tra kháng phát lại: THẤT BẠI");
      }
    } 
    
    else if (scId === 'tampering') {
      logToTerminal("\n================================================================");
      logToTerminal("KỊCH BẢN 4: Kháng sửa đổi (Sửa đổi các trường bằng chứng)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Alice tạo một bằng chứng phi tương tác hợp lệ với ngữ cảnh 'login'...");
      const r = randomBigIntBelow(Q);
      const t = modPow(G, r, P);
      const c = hashChallenge(G, alicePublicY, t, "login");
      const s = (r + c * aliceSecretX) % Q;
      
      logToTerminal("  [ALICE (Client)] Tạo một bằng chứng hợp lệ:");
      logToTerminal(`    - Bằng chứng hợp lệ: { t: ${formatBigInt(t, 8)}, c: ${formatBigInt(c, 8)}, s: ${formatBigInt(s, 8)} }`);
      await delay(300);

      logToTerminal("  Thử nghiệm 4.1: Sửa đổi giá trị phản hồi s' = s + 1 mod Q...");
      const badS = (s + 1n) % Q;
      const r1 = (hashChallenge(G, alicePublicY, t, "login") === c) && (modPow(G, badS, P) === (t * modPow(alicePublicY, c, P)) % P);
      logToTerminal(`    - Giá trị lỗi s': ${formatBigInt(badS, 12)}`);
      logToTerminal(`    - LHS = G^s' mod P = ${formatBigInt(modPow(G, badS, P), 12)}`);
      logToTerminal(`    - RHS = (t * y^c) mod P = ${formatBigInt((t * modPow(alicePublicY, c, P)) % P, 12)}`);
      logToTerminal(`    - Chấp nhận phản hồi bị sửa đổi? -> ${r1 ? "Đúng" : "Sai"}`);
      await delay(300);

      logToTerminal("  Thử nghiệm 4.2: Sửa đổi giá trị cam kết t' = t + 1 mod P...");
      const badT = (t + 1n) % P;
      const expectedC_badT = hashChallenge(G, alicePublicY, badT, "login");
      const r2 = (expectedC_badT === c) && (modPow(G, s, P) === (badT * modPow(alicePublicY, c, P)) % P);
      logToTerminal(`    - Giá trị lỗi t': ${formatBigInt(badT, 12)}`);
      logToTerminal(`    - expectedC_badT = Hash(G || y || t' || 'login') = ${formatBigInt(expectedC_badT, 12)}`);
      logToTerminal(`    - LHS = G^s mod P = ${formatBigInt(modPow(G, s, P), 12)}`);
      logToTerminal(`    - RHS = (t' * y^c) mod P = ${formatBigInt((badT * modPow(alicePublicY, c, P)) % P, 12)}`);
      logToTerminal(`    - Chấp nhận cam kết bị sửa đổi? -> ${r2 ? "Đúng" : "Sai"}`);
      await delay(300);

      logToTerminal("  Thử nghiệm 4.3: Sửa đổi giá trị thử thách c' = c + 1 mod Q...");
      const badC = (c + 1n) % Q;
      const r3 = (hashChallenge(G, alicePublicY, t, "login") === badC) && (modPow(G, s, P) === (t * modPow(alicePublicY, badC, P)) % P);
      logToTerminal(`    - Giá trị lỗi c': ${formatBigInt(badC, 12)}`);
      logToTerminal(`    - expectedC = Hash(G || y || t || 'login') = ${formatBigInt(hashChallenge(G, alicePublicY, t, "login"), 12)}`);
      logToTerminal(`    - LHS = G^s mod P = ${formatBigInt(modPow(G, s, P), 12)}`);
      logToTerminal(`    - RHS = (t * y^c') mod P = ${formatBigInt((t * modPow(alicePublicY, badC, P)) % P, 12)}`);
      logToTerminal(`    - Chấp nhận thử thách bị sửa đổi? -> ${r3 ? "Đúng" : "Sai"}`);

      if (!r1 && !r2 && !r3) {
        logToTerminal("  ✓ Kiểm tra kháng sửa đổi: THÀNH CÔNG");
      } else {
        logToTerminal("  ✗ Kiểm tra kháng sửa đổi: THẤT BẠI");
      }
    } 
    
    else if (scId === 'zero_knowledge') {
      logToTerminal("\n================================================================");
      logToTerminal("KỊCH BẢN 5: Không tiết lộ tri thức (Hội thoại giả lập được xác thực thành công)");
      logToTerminal("================================================================");
      await delay(300);

      logToTerminal("  Bộ mô phỏng (Simulator) chạy mà KHÔNG CẦN biết khóa bí mật x.");
      logToTerminal("  Nhắm mục tiêu vào Khóa công khai y của Alice = " + formatBigInt(alicePublicY, 12));
      logToTerminal("  Tạo bản ghi hội thoại {t_sim, c_sim, s_sim} bằng cách chọn ngẫu nhiên c, s trước...");
      await delay(300);

      // Chạy thử mẫu (Demo)
      const demo_c = randomBigIntBelow(Q);
      const demo_s = randomBigIntBelow(Q);
      const demo_y_inv_c = modPow(alicePublicY, Q - demo_c, P);
      const demo_t = (modPow(G, demo_s, P) * demo_y_inv_c) % P;
      const demo_lhs = modPow(G, demo_s, P);
      const demo_rhs = (demo_t * modPow(alicePublicY, demo_c, P)) % P;
      
      logToTerminal("  [SIMULATOR] Tạo hội thoại mẫu (Demo Transcript) không dùng x:");
      logToTerminal("    1. Chọn ngẫu nhiên c_sim, s_sim:");
      logToTerminal(`       c_sim = ${formatBigInt(demo_c, 12)}`);
      logToTerminal(`       s_sim = ${formatBigInt(demo_s, 12)}`);
      logToTerminal("    2. Tính ngược lại cam kết t_sim:");
      logToTerminal("       t_sim = G^s_sim * y^(-c_sim) mod P = G^s_sim * y^(Q - c_sim) mod P");
      logToTerminal(`       Thế số: y^(Q - c_sim) mod P = ${formatBigInt(demo_y_inv_c, 12)}`);
      logToTerminal(`       Kết quả t_sim = ${formatBigInt(demo_t, 12)}`);
      logToTerminal("    3. Phía xác thực (Server) kiểm tra hội thoại giả lập:");
      logToTerminal(`       LHS = G^s_sim mod P = ${formatBigInt(demo_lhs, 12)}`);
      logToTerminal(`       RHS = (t_sim * y^c_sim) mod P = ${formatBigInt(demo_rhs, 12)}`);
      logToTerminal(`       Xác thực: LHS == RHS (${formatBigInt(demo_lhs, 4)} == ${formatBigInt(demo_rhs, 4)}) -> ${demo_lhs === demo_rhs ? "Khớp" : "Không khớp"}`);
      await delay(300);

      let passed = 0;
      const trials = 100;
      logToTerminal(`  Đang chạy ${trials} thử nghiệm giả lập...`);
      
      for (let i = 0; i < trials; i++) {
        // Chọn random c, s
        const c_sim = randomBigIntBelow(Q);
        const s_sim = randomBigIntBelow(Q);
        // Tính t_sim = g^s * y^(-c) mod p
        // Trong nhóm con QR cấp nguyên tố q, y^(-c) = y^(q-c) mod p
        const y_inv_c = modPow(alicePublicY, Q - c_sim, P);
        const t_sim = (modPow(G, s_sim, P) * y_inv_c) % P;

        // Kiểm tra phương trình xác thực: g^s == t * y^c mod p
        const lhs = modPow(G, s_sim, P);
        const rhs = (t_sim * modPow(alicePublicY, c_sim, P)) % P;
        if (lhs === rhs) {
          passed++;
        }

        // Tạm giải phóng luồng chính mỗi 5 vòng lặp để tránh treo UI
        if (i % 5 === 0) {
          await delay(0);
        }
      }

      logToTerminal(`    - Kết quả xác thực hội thoại giả lập (không biết x): ${passed}/${trials}`);
      logToTerminal("    -> Hội thoại giả lập giống hệt hội thoại thực được tạo ra hoàn toàn không cần x;");
      logToTerminal("       chứng minh hội thoại thực không rò rỉ bất kỳ thông tin nào về khóa bí mật x.");

      if (passed === trials) {
        logToTerminal("  ✓ Xác thực bộ mô phỏng Không tiết lộ tri thức: THÀNH CÔNG");
      } else {
        logToTerminal("  ✗ Xác thực bộ mô phỏng Không tiết lộ tri thức: THẤT BẠI");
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
