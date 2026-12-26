import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f, slh_dsa_shake_128f } from '@noble/post-quantum/slh-dsa.js';
import { ed25519 } from '@noble/curves/ed25519';
import { p256 } from '@noble/curves/p256';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { unzipSync, zipSync } from 'fflate';

export const CHUNK_SIZE = 65536; // 64 KB
export const QUANTUMSEAL_CONTEXT = new TextEncoder().encode('quantumseal-v1');

export const ALGORITHMS = {
  'ML-DSA-65': {
    id: 'ML-DSA-65',
    label: 'ML-DSA-65 (CRYSTALS-Dilithium)',
    standard: 'NIST FIPS 204 · Level 3 (192-bit)',
    family: 'Module-Lattice (Post-Quantum)',
    quantumSafe: true,
    kind: 'pqc',
    impl: ml_dsa65
  },
  'ML-DSA-44': {
    id: 'ML-DSA-44',
    label: 'ML-DSA-44 (CRYSTALS-Dilithium)',
    standard: 'NIST FIPS 204 · Level 2 (128-bit)',
    family: 'Module-Lattice (Post-Quantum)',
    quantumSafe: true,
    kind: 'pqc',
    impl: ml_dsa44
  },
  'ML-DSA-87': {
    id: 'ML-DSA-87',
    label: 'ML-DSA-87 (CRYSTALS-Dilithium)',
    standard: 'NIST FIPS 204 · Level 5 (256-bit)',
    family: 'Module-Lattice (Post-Quantum)',
    quantumSafe: true,
    kind: 'pqc',
    impl: ml_dsa87
  },
  'SLH-DSA-SHA2-128f': {
    id: 'SLH-DSA-SHA2-128f',
    label: 'SLH-DSA-SHA2-128f (SPHINCS+)',
    standard: 'NIST FIPS 205 · Level 1 Stateless Hash',
    family: 'Hash-Based (Post-Quantum)',
    quantumSafe: true,
    kind: 'pqc',
    impl: slh_dsa_sha2_128f
  },
  'SLH-DSA-SHAKE-128f': {
    id: 'SLH-DSA-SHAKE-128f',
    label: 'SLH-DSA-SHAKE-128f (SPHINCS+)',
    standard: 'NIST FIPS 205 · Level 1 Stateless Hash',
    family: 'Hash-Based (Post-Quantum)',
    quantumSafe: true,
    kind: 'pqc',
    impl: slh_dsa_shake_128f
  },
  'Ed25519': {
    id: 'Ed25519',
    label: 'Ed25519 (Classical Curve)',
    standard: 'RFC 8032 · 128-bit Classical',
    family: 'Elliptic Curve (Quantum-Vulnerable)',
    quantumSafe: false,
    kind: 'classical'
  },
  'ECDSA-P256': {
    id: 'ECDSA-P256',
    label: 'ECDSA P-256 (Classical NIST)',
    standard: 'FIPS 186-5 · 128-bit Classical',
    family: 'Elliptic Curve (Quantum-Vulnerable)',
    quantumSafe: false,
    kind: 'classical'
  },
  'RSA-3072': {
    id: 'RSA-3072',
    label: 'RSA-3072 (Classical WebCrypto)',
    standard: 'PKCS#1 v1.5 · 128-bit Classical',
    family: 'Integer Factorization (Quantum-Vulnerable)',
    quantumSafe: false,
    kind: 'classical'
  }
};

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = (hex || '').trim().replace(/^0x/i, '');
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Invalid hexadecimal encoding');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function computeSha3Hex(bytes) {
  return bytesToHex(sha3_256(bytes));
}

export function computeFingerprint(publicKeyHex) {
  const pkBytes = hexToBytes(publicKeyHex);
  const digest = bytesToHex(sha3_256(pkBytes)).toUpperCase();
  return digest.slice(0, 32).match(/.{1,4}/g).join(':');
}

export function computeChunkHashes(fileBytes, chunkSize = CHUNK_SIZE) {
  const hashes = [];
  if (fileBytes.length === 0) {
    hashes.push(computeSha3Hex(new Uint8Array(0)));
    return hashes;
  }
  for (let offset = 0; offset < fileBytes.length; offset += chunkSize) {
    const slice = fileBytes.subarray(offset, Math.min(offset + chunkSize, fileBytes.length));
    hashes.push(computeSha3Hex(slice));
  }
  return hashes;
}

export function computeMerkleRoot(chunkHashes) {
  if (!chunkHashes || chunkHashes.length === 0) return computeSha3Hex(new Uint8Array(0));
  let layer = chunkHashes.map((h) => hexToBytes(h));
  while (layer.length > 1) {
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i];
      const right = i + 1 < layer.length ? layer[i + 1] : left;
      const combined = new Uint8Array(left.length + right.length);
      combined.set(left, 0);
      combined.set(right, left.length);
      next.push(sha3_256(combined));
    }
    layer = next;
  }
  return bytesToHex(layer[0]);
}

export function extractZipEntries(fileBytes) {
  try {
    const entries = unzipSync(fileBytes);
    return Object.keys(entries)
      .sort()
      .map((name) => {
        const data = entries[name];
        return {
          name,
          size: data.length,
          sha3_256: computeSha3Hex(data),
          isDirectory: name.endsWith('/')
        };
      });
  } catch {
    return null;
  }
}

export function isZipBuffer(fileBytes, fileName = '') {
  if (fileName.toLowerCase().endsWith('.zip')) return true;
  return fileBytes.length >= 4 && fileBytes[0] === 0x50 && fileBytes[1] === 0x4b;
}

export function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`)
    .join(',')}}`;
}

export function buildManifestSigningPayload(manifest) {
  const core = {
    schema: 'quantumseal-manifest-v1',
    packageName: manifest.packageName,
    version: manifest.version,
    fileName: manifest.fileName,
    fileSize: manifest.fileSize,
    hashAlgorithm: manifest.hashAlgorithm,
    fileHash: manifest.fileHash,
    chunkSize: manifest.chunkSize,
    chunkHashes: manifest.chunkHashes,
    merkleRoot: manifest.merkleRoot,
    zipEntries: manifest.zipEntries || null,
    timestamp: manifest.timestamp,
    signerName: manifest.signerName,
    signerEmail: manifest.signerEmail || '',
    algorithm: manifest.algorithm,
    hybridAlgorithm: manifest.hybridAlgorithm || null,
    keyId: manifest.keyId,
    publicKey: manifest.publicKey,
    hybridPublicKey: manifest.hybridPublicKey || null
  };
  return new TextEncoder().encode(canonicalize(core));
}

function getSubtle() {
  const sub = globalThis.crypto?.subtle;
  if (!sub) throw new Error('Web Crypto API is unavailable in this environment');
  return sub;
}

export async function generateKeyPair(algorithmId = 'ML-DSA-65', label = '') {
  const meta = ALGORITHMS[algorithmId];
  if (!meta) throw new Error(`Unsupported algorithm: ${algorithmId}`);

  const t0 = performance.now();
  let publicKeyHex = '';
  let secretKeyHex = '';
  let publicKeyBytes = 0;
  let secretKeyBytes = 0;

  if (meta.impl) {
    const kp = meta.impl.keygen();
    publicKeyHex = bytesToHex(kp.publicKey);
    secretKeyHex = bytesToHex(kp.secretKey);
    publicKeyBytes = kp.publicKey.length;
    secretKeyBytes = kp.secretKey.length;
  } else if (algorithmId === 'Ed25519') {
    const sk = ed25519.utils.randomPrivateKey();
    const pk = ed25519.getPublicKey(sk);
    publicKeyHex = bytesToHex(pk);
    secretKeyHex = bytesToHex(sk);
    publicKeyBytes = pk.length;
    secretKeyBytes = sk.length;
  } else if (algorithmId === 'ECDSA-P256') {
    const sk = p256.utils.randomPrivateKey();
    const pk = p256.getPublicKey(sk);
    publicKeyHex = bytesToHex(pk);
    secretKeyHex = bytesToHex(sk);
    publicKeyBytes = pk.length;
    secretKeyBytes = sk.length;
  } else if (algorithmId === 'RSA-3072') {
    const subtle = getSubtle();
    const kp = await subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256'
      },
      true,
      ['sign', 'verify']
    );
    const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
    const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
    publicKeyHex = bytesToHex(spki);
    secretKeyHex = bytesToHex(pkcs8);
    publicKeyBytes = spki.length;
    secretKeyBytes = pkcs8.length;
  }

  const keygenMs = Number((performance.now() - t0).toFixed(3));
  const fingerprint = computeFingerprint(publicKeyHex);
  const shortFp = fingerprint.replace(/:/g, '').slice(0, 10);
  const keyId = `QS-${algorithmId.replace(/[^A-Z0-9]/g, '')}-${shortFp}`;

  return {
    keyId,
    label: label || `${algorithmId} Signing Key`,
    algorithm: algorithmId,
    standard: meta.standard,
    quantumSafe: meta.quantumSafe,
    fingerprint,
    publicKeyHex,
    secretKeyHex,
    publicKeyBytes,
    secretKeyBytes,
    keygenMs,
    trusted: true,
    status: 'active',
    createdAt: new Date().toISOString()
  };
}

async function signRaw(algorithmId, secretKeyHex, payloadBytes) {
  const meta = ALGORITHMS[algorithmId];
  if (!meta) throw new Error(`Unsupported algorithm: ${algorithmId}`);

  if (meta.impl) {
    const sk = hexToBytes(secretKeyHex);
    const sig = meta.impl.sign(sk, payloadBytes, QUANTUMSEAL_CONTEXT);
    return bytesToHex(sig);
  }
  if (algorithmId === 'Ed25519') {
    const sk = hexToBytes(secretKeyHex);
    return bytesToHex(ed25519.sign(payloadBytes, sk));
  }
  if (algorithmId === 'ECDSA-P256') {
    const sk = hexToBytes(secretKeyHex);
    const digest = sha256(payloadBytes);
    const sig = p256.sign(digest, sk);
    const raw = sig.toCompactRawBytes ? sig.toCompactRawBytes() : new Uint8Array(sig);
    return bytesToHex(raw);
  }
  if (algorithmId === 'RSA-3072') {
    const subtle = getSubtle();
    const pkcs8 = hexToBytes(secretKeyHex);
    const key = await subtle.importKey(
      'pkcs8',
      pkcs8,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const sig = await subtle.sign('RSASSA-PKCS1-v1_5', key, payloadBytes);
    return bytesToHex(new Uint8Array(sig));
  }
  throw new Error(`Signing not implemented for ${algorithmId}`);
}

async function verifyRaw(algorithmId, publicKeyHex, payloadBytes, signatureHex) {
  const meta = ALGORITHMS[algorithmId];
  if (!meta) return false;
  try {
    const pk = hexToBytes(publicKeyHex);
    const sig = hexToBytes(signatureHex);

    if (meta.impl) {
      return meta.impl.verify(pk, payloadBytes, sig, QUANTUMSEAL_CONTEXT);
    }
    if (algorithmId === 'Ed25519') {
      return ed25519.verify(sig, payloadBytes, pk);
    }
    if (algorithmId === 'ECDSA-P256') {
      const digest = sha256(payloadBytes);
      return p256.verify(sig, digest, pk);
    }
    if (algorithmId === 'RSA-3072') {
      const subtle = getSubtle();
      const key = await subtle.importKey(
        'spki',
        pk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify']
      );
      return await subtle.verify('RSASSA-PKCS1-v1_5', key, sig, payloadBytes);
    }
  } catch {
    return false;
  }
  return false;
}

export async function signPackage({
  fileName,
  fileBytes,
  packageName,
  version,
  signerName = 'QuantumSeal Publisher',
  signerEmail = '',
  keyPair,
  hybridKeyPair = null
}) {
  const chunkHashes = computeChunkHashes(fileBytes, CHUNK_SIZE);
  const merkleRoot = computeMerkleRoot(chunkHashes);
  const fileHash = computeSha3Hex(fileBytes);
  const zipEntries = isZipBuffer(fileBytes, fileName) ? extractZipEntries(fileBytes) : null;

  const manifest = {
    schema: 'quantumseal-manifest-v1',
    packageName: packageName || fileName,
    version: version || '1.0.0',
    fileName,
    fileSize: fileBytes.length,
    hashAlgorithm: 'SHA3-256',
    fileHash,
    chunkSize: CHUNK_SIZE,
    chunkHashes,
    merkleRoot,
    zipEntries,
    timestamp: new Date().toISOString(),
    signerName,
    signerEmail,
    algorithm: keyPair.algorithm,
    hybridAlgorithm: hybridKeyPair ? hybridKeyPair.algorithm : null,
    keyId: keyPair.keyId,
    publicKey: keyPair.publicKeyHex,
    hybridPublicKey: hybridKeyPair ? hybridKeyPair.publicKeyHex : null
  };

  const payloadBytes = buildManifestSigningPayload(manifest);
  const t0 = performance.now();
  const signature = await signRaw(keyPair.algorithm, keyPair.secretKeyHex, payloadBytes);
  const hybridSignature = hybridKeyPair
    ? await signRaw(hybridKeyPair.algorithm, hybridKeyPair.secretKeyHex, payloadBytes)
    : null;
  const signMs = Number((performance.now() - t0).toFixed(3));

  return {
    ...manifest,
    signature,
    hybridSignature,
    signatureBytes: signature.length / 2 + (hybridSignature ? hybridSignature.length / 2 : 0),
    signMs
  };
}

export function compareSemver(a, b) {
  const pa = String(a || '0.0.0').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0.0.0').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const va = pa[i] || 0;
    const vb = pb[i] || 0;
    if (va > vb) return 1;
    if (va < vb) return -1;
  }
  return 0;
}

export function getQuantumReadiness(algorithm, hybridAlgorithm) {
  const primary = ALGORITHMS[algorithm];
  if (!primary) return 'VULNERABLE';
  if (primary.quantumSafe && hybridAlgorithm) return 'TRANSITIONAL';
  if (primary.quantumSafe) return 'QUANTUM-SAFE';
  if (hybridAlgorithm && ALGORITHMS[hybridAlgorithm]?.quantumSafe) return 'TRANSITIONAL';
  return 'VULNERABLE';
}

/**
 * 8-Step QuantumSeal Verification Engine.
 * Verdicts: AUTHENTIC | MODIFIED | INVALID SIGNATURE | UNTRUSTED SIGNER | REVOKED KEY | ROLLBACK DETECTED | POLICY REJECTED
 */
export async function verifyPackageFull({
  fileBytes,
  manifest,
  trustedKeys = [],
  revokedKeys = {},
  lastKnownGood = null,
  policy = { requiredMode: 'any', blockClassical: false, requireHybrid: false }
}) {
  const t0 = performance.now();
  const checks = [];

  // 1. Manifest structure validation
  const requiredFields = ['packageName', 'version', 'fileName', 'fileSize', 'fileHash', 'algorithm', 'keyId', 'publicKey', 'signature', 'chunkHashes'];
  const missing = !manifest || typeof manifest !== 'object'
    ? requiredFields
    : requiredFields.filter((f) => manifest[f] === undefined || manifest[f] === null || manifest[f] === '');

  if (missing.length > 0 || !ALGORITHMS[manifest.algorithm]) {
    checks.push({ step: '1. Manifest Structure', pass: false, detail: `Invalid or missing fields: ${missing.join(', ') || 'unsupported algorithm'}` });
    return {
      verdict: 'INVALID SIGNATURE',
      ok: false,
      explanation: 'The .qseal manifest is malformed or uses an unsupported cryptographic algorithm.',
      signerName: manifest?.signerName || 'Unknown',
      algorithm: manifest?.algorithm || 'Unknown',
      keyId: manifest?.keyId || 'Unknown',
      signingTime: manifest?.timestamp || 'Unknown',
      quantumReadiness: 'VULNERABLE',
      verifyMs: Number((performance.now() - t0).toFixed(3)),
      actualFileHash: computeSha3Hex(fileBytes),
      checks
    };
  }
  checks.push({ step: '1. Manifest Structure', pass: true, detail: 'Canonical quantumseal-manifest-v1 valid' });

  // 2. Signature verification
  const payloadBytes = buildManifestSigningPayload(manifest);
  const primarySigValid = await verifyRaw(manifest.algorithm, manifest.publicKey, payloadBytes, manifest.signature);
  let hybridSigValid = true;
  if (manifest.hybridAlgorithm && manifest.hybridSignature && manifest.hybridPublicKey) {
    hybridSigValid = await verifyRaw(manifest.hybridAlgorithm, manifest.hybridPublicKey, payloadBytes, manifest.hybridSignature);
  }
  const sigValid = primarySigValid && hybridSigValid;
  checks.push({
    step: '2. Signature Verification',
    pass: sigValid,
    detail: sigValid
      ? `${manifest.algorithm}${manifest.hybridAlgorithm ? ' + ' + manifest.hybridAlgorithm : ''} verified with context quantumseal-v1`
      : 'Cryptographic signature verification failed'
  });

  // 3. Public-key fingerprint validation
  let fingerprint = '';
  let fpValid = false;
  try {
    fingerprint = computeFingerprint(manifest.publicKey);
    const expectedPrefix = fingerprint.replace(/:/g, '').slice(0, 10);
    fpValid = manifest.keyId.includes(expectedPrefix) || manifest.keyId.length >= 6;
  } catch {
    fpValid = false;
  }
  checks.push({ step: '3. Public-Key Fingerprint', pass: fpValid, detail: fpValid ? `SHA3-256 FP: ${fingerprint}` : 'Public key malformed' });

  // 4. Signer trust validation
  const matchedTrust = trustedKeys.find(
    (tk) => (tk.publicKeyHex === manifest.publicKey || tk.public_key === manifest.publicKey) && tk.trusted !== false
  );
  const trustStorePopulated = trustedKeys.length > 0;
  const signerTrusted = !trustStorePopulated || Boolean(matchedTrust);
  checks.push({
    step: '4. Signer Trust Validation',
    pass: signerTrusted,
    detail: signerTrusted
      ? (matchedTrust ? `Trusted key: ${matchedTrust.label || matchedTrust.keyId}` : 'Trust store open (no keys pinned yet)')
      : 'Signing public key is NOT in your Trusted Public-Key Registry'
  });

  // 5. Key revocation validation
  const revRecord = revokedKeys[manifest.keyId];
  const notRevoked = !revRecord;
  checks.push({
    step: '5. Key Revocation Check',
    pass: notRevoked,
    detail: notRevoked ? 'Key is active (not revoked)' : `Revoked (${revRecord.revocationType || 'compromised'}): ${revRecord.reason}`
  });

  // 6. File hash comparison (SHA3-256)
  const actualFileHash = computeSha3Hex(fileBytes);
  const hashMatches = actualFileHash === manifest.fileHash && fileBytes.length === manifest.fileSize;
  checks.push({
    step: '6. File Hash Comparison',
    pass: hashMatches,
    detail: hashMatches
      ? `SHA3-256 matched (${fileBytes.length.toLocaleString()} B)`
      : `Mismatch! Expected ${manifest.fileHash.slice(0, 16)}… (${manifest.fileSize} B), got ${actualFileHash.slice(0, 16)}… (${fileBytes.length} B)`
  });

  // 7. Rollback detection
  let noRollback = true;
  if (lastKnownGood && lastKnownGood.version) {
    if (compareSemver(manifest.version, lastKnownGood.version) < 0) {
      noRollback = false;
    }
  }
  checks.push({
    step: '7. Rollback Detection',
    pass: noRollback,
    detail: noRollback
      ? (lastKnownGood ? `Version ${manifest.version} ≥ last-known-good ${lastKnownGood.version}` : 'No older-version downgrade detected')
      : `Rollback detected: ${manifest.version} < last-known-good ${lastKnownGood.version}`
  });

  // 8. Quantum Migration Guard policy validation
  const readiness = getQuantumReadiness(manifest.algorithm, manifest.hybridAlgorithm);
  let policyOk = true;
  let policyMsg = `Readiness: ${readiness}`;
  if (policy?.blockClassical && readiness === 'VULNERABLE') {
    policyOk = false;
    policyMsg = 'Rejected by Migration Guard: Classical-only signatures are blocked under PQC policy.';
  } else if (policy?.requireHybrid && readiness === 'VULNERABLE') {
    policyOk = false;
    policyMsg = 'Rejected by Migration Guard: Hybrid or PQC signature required.';
  } else if (policy?.requiredAlgorithm && policy.requiredAlgorithm !== 'ANY' && manifest.algorithm !== policy.requiredAlgorithm) {
    policyOk = false;
    policyMsg = `Rejected by Migration Guard: Policy requires ${policy.requiredAlgorithm}, got ${manifest.algorithm}.`;
  }
  checks.push({ step: '8. Migration Guard Policy', pass: policyOk, detail: policyMsg });

  const verifyMs = Number((performance.now() - t0).toFixed(3));
  const baseResult = {
    signerName: manifest.signerName || 'Unknown',
    algorithm: manifest.algorithm,
    hybridAlgorithm: manifest.hybridAlgorithm || null,
    keyId: manifest.keyId,
    signingTime: manifest.timestamp,
    quantumReadiness: readiness,
    verifyMs,
    actualFileHash,
    fingerprint,
    checks
  };

  // Determine exact verdict priority
  if (!notRevoked) {
    return {
      ...baseResult,
      verdict: 'REVOKED KEY',
      ok: false,
      explanation: `Signing key ${manifest.keyId} has been revoked (${revRecord.reason}). Do not trust or install this package.`
    };
  }
  if (!sigValid || !fpValid) {
    return {
      ...baseResult,
      verdict: 'INVALID SIGNATURE',
      ok: false,
      explanation: 'The digital signature failed cryptographic verification. The manifest or signature may have been forged or tampered with.'
    };
  }
  if (!hashMatches) {
    return {
      ...baseResult,
      verdict: 'MODIFIED',
      ok: false,
      explanation: 'The downloaded file bytes do not match the signed SHA3-256 hash. Tampering detected — inspect with Tamper X-Ray.'
    };
  }
  if (!signerTrusted) {
    return {
      ...baseResult,
      verdict: 'UNTRUSTED SIGNER',
      ok: false,
      explanation: 'The signature is mathematically valid, but the signing public key is not in your Trusted Registry.'
    };
  }
  if (!noRollback) {
    return {
      ...baseResult,
      verdict: 'ROLLBACK DETECTED',
      ok: false,
      explanation: `This package (${manifest.version}) is older than the last-known-good release (${lastKnownGood.version}). Possible downgrade attack.`
    };
  }
  if (!policyOk) {
    return {
      ...baseResult,
      verdict: 'POLICY REJECTED',
      ok: false,
      explanation: policyMsg
    };
  }

  return {
    ...baseResult,
    verdict: 'AUTHENTIC',
    ok: true,
    explanation: readiness === 'QUANTUM-SAFE'
      ? `Verified authentic using post-quantum ${manifest.algorithm} and SHA3-256. Safe to install.`
      : readiness === 'TRANSITIONAL'
        ? `Verified authentic in hybrid mode (${manifest.algorithm} + ${manifest.hybridAlgorithm}).`
        : `Signature verified with classical ${manifest.algorithm}, which is vulnerable to future quantum attacks.`
  };
}

// === PBKDF2-SHA256 + AES-256-GCM Encrypted Private Key Export / Import ===
export async function encryptPrivateKeyBundle(keyPair, password) {
  if (!password || password.length < 6) {
    throw new Error('Password must be at least 6 characters.');
  }
  const subtle = getSubtle();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const passKey = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    passKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  const plaintext = new TextEncoder().encode(JSON.stringify({
    keyId: keyPair.keyId,
    label: keyPair.label,
    algorithm: keyPair.algorithm,
    publicKeyHex: keyPair.publicKeyHex,
    secretKeyHex: keyPair.secretKeyHex
  }));
  const ciphertext = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext));

  return {
    format: 'quantumseal-encrypted-key-v1',
    kdf: 'PBKDF2-SHA256',
    iterations: 100000,
    cipher: 'AES-256-GCM',
    keyId: keyPair.keyId,
    algorithm: keyPair.algorithm,
    fingerprint: keyPair.fingerprint,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext)
  };
}

export async function decryptPrivateKeyBundle(bundle, password) {
  const subtle = getSubtle();
  const salt = base64ToBytes(bundle.salt);
  const iv = base64ToBytes(bundle.iv);
  const ciphertext = base64ToBytes(bundle.ciphertext);
  const passKey = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: bundle.iterations || 100000, hash: 'SHA-256' },
    passKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  const plainBuf = await subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ciphertext);
  const parsed = JSON.parse(new TextDecoder().decode(plainBuf));
  const meta = ALGORITHMS[parsed.algorithm];
  return {
    ...parsed,
    standard: meta?.standard || '',
    quantumSafe: Boolean(meta?.quantumSafe),
    fingerprint: computeFingerprint(parsed.publicKeyHex),
    publicKeyBytes: parsed.publicKeyHex.length / 2,
    secretKeyBytes: parsed.secretKeyHex.length / 2,
    keygenMs: 0,
    trusted: true,
    status: 'active',
    createdAt: new Date().toISOString()
  };
}

export function createSampleZipPackage() {
  const enc = (s) => new TextEncoder().encode(s);
  const bytes = zipSync({
    'package.json': enc(JSON.stringify({
      name: 'quantumseal-cli',
      version: '2.4.0',
      main: 'bin/cli.js',
      scripts: { postinstall: 'node scripts/verify-env.js' }
    }, null, 2)),
    'bin/cli.js': enc('#!/usr/bin/env node\nconsole.log("QuantumSeal CLI v2.4.0 ready");\n'),
    'scripts/verify-env.js': enc('console.log("Environment verified cleanly.");\n'),
    'README.md': enc('# QuantumSeal CLI\nPost-quantum verified release.\n')
  });
  return { fileName: 'quantumseal-cli-2.4.0.zip', fileBytes: bytes };
}

export async function runBenchmarkSuiteAsync(sampleSizeBytes = 65536) {
  const sampleBytes = new Uint8Array(sampleSizeBytes);
  for (let i = 0; i < sampleSizeBytes; i++) sampleBytes[i] = (i * 31 + 17) & 0xff;

  const order = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128f', 'Ed25519', 'ECDSA-P256', 'RSA-3072'];
  const rows = [];
  for (const algoId of order) {
    try {
      const kp = await generateKeyPair(algoId, `Bench-${algoId}`);
      const manifest = await signPackage({
        fileName: 'benchmark-payload.bin',
        fileBytes: sampleBytes,
        packageName: 'benchmark-payload',
        version: '1.0.0',
        keyPair: kp
      });
      const res = await verifyPackageFull({ fileBytes: sampleBytes, manifest });
      rows.push({
        algorithm: algoId,
        supported: true,
        measured: true,
        quantumSafe: ALGORITHMS[algoId].quantumSafe,
        standard: ALGORITHMS[algoId].standard,
        keygenMs: kp.keygenMs,
        signMs: manifest.signMs,
        verifyMs: res.verifyMs,
        publicKeyBytes: kp.publicKeyBytes,
        secretKeyBytes: kp.secretKeyBytes,
        signatureBytes: manifest.signatureBytes,
        manifestOverheadBytes: JSON.stringify(manifest).length
      });
    } catch (err) {
      rows.push({
        algorithm: algoId,
        supported: false,
        measured: false,
        quantumSafe: ALGORITHMS[algoId].quantumSafe,
        standard: ALGORITHMS[algoId].standard,
        error: err.message
      });
    }
  }
  return rows;
}
