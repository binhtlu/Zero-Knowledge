import CryptoJS from 'crypto-js';

// ---------------------------------------------------------------------------
// 1. PUBLIC GROUP PARAMETERS (RFC 3526 2048-bit MODP Safe Prime Group)
// ---------------------------------------------------------------------------
export const P_HEX = 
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

export const P = BigInt("0x" + P_HEX);
export const Q = (P - 1n) / 2n;
export const G = 4n; // Generator of the order-q subgroup (2^2 is a QR)

// ---------------------------------------------------------------------------
// 2. CRYPTOGRAPHIC UTILITY FUNCTIONS
// ---------------------------------------------------------------------------

// Modular exponentiation: (base^exponent) % modulus
export function modPow(base, exponent, modulus) {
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
export function randomBigIntBelow(max) {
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
export function hashChallenge(g, y, t, contextStr) {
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
export function formatBigInt(num, length = 12) {
  if (num === null || num === undefined) return "";
  const hex = num.toString(16).toUpperCase();
  if (hex.length <= length * 2) return "0x" + hex;
  return `0x${hex.slice(0, length)}...${hex.slice(-length)}`;
}
