// modPow implementation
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

// randomBigIntBelow implementation
function randomBigIntBelow(max) {
  const bitLength = max.toString(2).length;
  const byteLength = (bitLength + 7) >> 3;
  const array = new Uint8Array(byteLength);
  while (true) {
    self.crypto.getRandomValues(array);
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

// hashChallengeWebCrypto implementation using native Web Crypto API (SHA-256)
async function hashChallenge(g, y, t, contextStr, Q) {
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
  
  const hashInputHex = gHex + "7c" + yHex + "7c" + tHex + "7c" + contextHex;
  
  // Convert hex string to Uint8Array
  const bytes = new Uint8Array(hashInputHex.length / 2);
  for (let i = 0; i < hashInputHex.length; i += 2) {
    bytes[i / 2] = parseInt(hashInputHex.slice(i, i + 2), 16);
  }
  
  const hashBuffer = await self.crypto.subtle.digest('SHA-256', bytes);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  
  return BigInt("0x" + hashHex) % Q;
}

self.onmessage = async (e) => {
  const { trials, aliceSecretX_str, alicePublicY_str, P_str, Q_str, G_str } = e.data;
  
  try {
    const P = BigInt(P_str);
    const Q = BigInt(Q_str);
    const G = BigInt(G_str);
    const aliceSecretX = BigInt(aliceSecretX_str);
    const alicePublicY = BigInt(alicePublicY_str);
    
    // 1. Keygen benchmark
    const startKeygen = performance.now();
    for (let i = 0; i < trials; i++) {
      const x = randomBigIntBelow(Q);
      modPow(G, x, P);
      
      if (i % Math.max(1, Math.floor(trials / 10)) === 0 || i === trials - 1) {
        self.postMessage({
          type: 'progress',
          percent: Math.round((i / trials) * 25),
          phase: `1/4: Đang đo Sinh khóa (KeyGen)... ${Math.round((i / trials) * 100)}%`
        });
      }
    }
    const timeKeygen = (performance.now() - startKeygen) / trials;

    // 2. Proof Generation (NI) benchmark
    const startProve = performance.now();
    for (let i = 0; i < trials; i++) {
      const r = randomBigIntBelow(Q);
      const t = modPow(G, r, P);
      const c = await hashChallenge(G, alicePublicY, t, "bench-run", Q);
      const s = (r + c * aliceSecretX) % Q;
      
      if (i % Math.max(1, Math.floor(trials / 10)) === 0 || i === trials - 1) {
        self.postMessage({
          type: 'progress',
          percent: 25 + Math.round((i / trials) * 25),
          phase: `2/4: Đang đo Tạo bằng chứng (Prove)... ${Math.round((i / trials) * 100)}%`
        });
      }
    }
    const timeProve = (performance.now() - startProve) / trials;

    // 3. Proof Verification (NI) benchmark
    // Create a sample proof to verify
    const r_sample = randomBigIntBelow(Q);
    const t_sample = modPow(G, r_sample, P);
    const c_sample = await hashChallenge(G, alicePublicY, t_sample, "bench-run", Q);
    const s_sample = (r_sample + c_sample * aliceSecretX) % Q;
    const sampleProof = { commitment: t_sample, challenge: c_sample, response: s_sample };

    const startVerify = performance.now();
    for (let i = 0; i < trials; i++) {
      const expectedC = await hashChallenge(G, alicePublicY, sampleProof.commitment, "bench-run", Q);
      const lhs = modPow(G, sampleProof.response, P);
      const rhs = (sampleProof.commitment * modPow(alicePublicY, expectedC, P)) % P;
      const _ = (expectedC === sampleProof.challenge && lhs === rhs);
      
      if (i % Math.max(1, Math.floor(trials / 10)) === 0 || i === trials - 1) {
        self.postMessage({
          type: 'progress',
          percent: 50 + Math.round((i / trials) * 25),
          phase: `3/4: Đang đo Xác minh (Verify)... ${Math.round((i / trials) * 100)}%`
        });
      }
    }
    const timeVerify = (performance.now() - startVerify) / trials;

    // 4. Full interactive session benchmark
    const startSession = performance.now();
    for (let i = 0; i < trials; i++) {
      const r = randomBigIntBelow(Q);
      const t = modPow(G, r, P);
      const c = randomBigIntBelow(Q);
      const s = (r + c * aliceSecretX) % Q;
      const lhs = modPow(G, s, P);
      const rhs = (t * modPow(alicePublicY, c, P)) % P;
      const _ = (lhs === rhs);
      
      if (i % Math.max(1, Math.floor(trials / 10)) === 0 || i === trials - 1) {
        self.postMessage({
          type: 'progress',
          percent: 75 + Math.round((i / trials) * 25),
          phase: `4/4: Đang đo Phiên tương tác (Session)... ${Math.round((i / trials) * 100)}%`
        });
      }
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

    self.postMessage({
      type: 'result',
      data: {
        trials,
        keygenTime: timeKeygen,
        proveTime: timeProve,
        verifyTime: timeVerify,
        sessionTime: timeSession,
        commitmentBytes: bytesCommitment,
        challengeBytes: bytesChallenge,
        responseBytes: bytesResponse,
        totalBytes: totalProofBytes,
        modulusBits: P.toString(2).length
      }
    });
  } catch (err) {
    self.postMessage({
      type: 'error',
      message: err.message
    });
  }
};
