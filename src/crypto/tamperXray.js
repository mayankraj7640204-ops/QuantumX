import {
  CHUNK_SIZE,
  computeChunkHashes,
  computeSha3Hex,
  extractZipEntries,
  isZipBuffer
} from './pqcEngine.js';

const INSTALL_HOOK_RE = /(postinstall|preinstall|install\.sh|setup\.py|package\.json|makefile|\.github\/workflows)/i;
const EXECUTABLE_RE = /\.(js|mjs|cjs|ts|py|sh|bash|zsh|exe|dll|so|dylib|bin|wasm|ps1|bat)$/i;
const DOCS_RE = /\.(md|txt|rst|license|csv)$/i;

export function analyzeTamperXray({
  fileBytes,
  manifest,
  verdictResult = null,
  lastKnownGood = null
}) {
  const actualChunks = computeChunkHashes(fileBytes, CHUNK_SIZE);
  const expectedChunks = manifest?.chunkHashes || [];
  const totalSlots = Math.max(expectedChunks.length, actualChunks.length);

  // B. Byte-level 64 KB chunk heatmap
  const heatmap = [];
  for (let i = 0; i < totalSlots; i++) {
    const startOffset = i * CHUNK_SIZE;
    const endOffset = Math.min(startOffset + CHUNK_SIZE - 1, Math.max(fileBytes.length, manifest?.fileSize || 0) - 1);
    const exp = expectedChunks[i] || null;
    const act = actualChunks[i] || null;

    let state = 'unchanged';
    if (exp && !act) state = 'missing';
    else if (!exp && act) state = 'suspicious';
    else if (exp !== act) state = 'modified';

    heatmap.push({
      index: i,
      state,
      startOffset,
      endOffset: Math.max(startOffset, endOffset),
      hexRange: `0x${startOffset.toString(16).padStart(5, '0')}–0x${Math.max(startOffset, endOffset).toString(16).padStart(5, '0')}`,
      expectedHash: exp,
      actualHash: act
    });
  }

  // A. ZIP Package File Map
  let zipDiff = null;
  if (manifest?.zipEntries && isZipBuffer(fileBytes, manifest.fileName)) {
    const receivedEntries = extractZipEntries(fileBytes) || [];
    const expMap = new Map(manifest.zipEntries.filter((e) => !e.isDirectory).map((e) => [e.name, e]));
    const recMap = new Map(receivedEntries.filter((e) => !e.isDirectory).map((e) => [e.name, e]));

    const unchanged = [];
    const modified = [];
    const added = [];
    const removed = [];

    for (const [name, exp] of expMap.entries()) {
      const rec = recMap.get(name);
      if (!rec) removed.push(exp);
      else if (rec.sha3_256 !== exp.sha3_256 || rec.size !== exp.size) {
        modified.push({ name, expectedSize: exp.size, actualSize: rec.size, expectedHash: exp.sha3_256, actualHash: rec.sha3_256 });
      } else {
        unchanged.push(exp);
      }
    }
    for (const [name, rec] of recMap.entries()) {
      if (!expMap.has(name)) added.push(rec);
    }

    zipDiff = { unchanged, modified, added, removed };
  }

  // C. Attack Classification Engine & D. Severity Analysis
  const modifiedChunks = heatmap.filter((c) => c.state === 'modified');
  const missingChunks = heatmap.filter((c) => c.state === 'missing');
  const suspiciousChunks = heatmap.filter((c) => c.state === 'suspicious');
  const sizeDelta = fileBytes.length - (manifest?.fileSize || 0);

  const classifications = [];
  const evidence = [];
  let severity = 'LOW';

  if (verdictResult?.verdict === 'INVALID SIGNATURE') {
    classifications.push('Signature forgery attempt');
    evidence.push('File digest matches or manifest was altered, while cryptographic signature verification failed.');
    severity = 'HIGH';
  }
  if (verdictResult?.verdict === 'REVOKED KEY') {
    classifications.push('Stolen or revoked key usage');
    evidence.push(`Package signed by revoked Key ID ${manifest?.keyId}.`);
    severity = 'CRITICAL';
  }
  if (verdictResult?.verdict === 'ROLLBACK DETECTED') {
    classifications.push('Downgrade / rollback attack');
    evidence.push(`Received version ${manifest?.version} is older than last-known-good ${lastKnownGood?.version}.`);
    severity = 'HIGH';
  }

  if (zipDiff) {
    if (zipDiff.modified.some((f) => INSTALL_HOOK_RE.test(f.name)) || zipDiff.added.some((f) => INSTALL_HOOK_RE.test(f.name))) {
      classifications.push('Install-hook tampering');
      evidence.push('Package manifest or install-hook script (e.g. package.json / install.sh / verify-env) was modified or added.');
      severity = 'CRITICAL';
    }
    if (zipDiff.added.length > 0) {
      const hasExec = zipDiff.added.some((f) => EXECUTABLE_RE.test(f.name));
      classifications.push(hasExec ? 'Possible code injection' : 'Unauthorized file injection');
      evidence.push(`Added ${zipDiff.added.length} unmanifested file(s): ${zipDiff.added.map((f) => f.name).join(', ')}`);
      if (hasExec) severity = 'CRITICAL';
      else if (severity !== 'CRITICAL') severity = 'HIGH';
    }
    if (zipDiff.modified.some((f) => EXECUTABLE_RE.test(f.name))) {
      classifications.push('Possible code injection');
      evidence.push(`Modified executable/script file(s): ${zipDiff.modified.filter((f) => EXECUTABLE_RE.test(f.name)).map((f) => f.name).join(', ')}`);
      severity = 'CRITICAL';
    }
    if (zipDiff.modified.length > 0 && zipDiff.modified.every((f) => DOCS_RE.test(f.name)) && zipDiff.added.length === 0) {
      classifications.push('Non-executable content modification');
      evidence.push(`Only documentation/text files modified: ${zipDiff.modified.map((f) => f.name).join(', ')}`);
      if (severity === 'LOW') severity = 'MEDIUM';
    }
    if (zipDiff.removed.length > 0) {
      classifications.push('Truncation or corruption');
      evidence.push(`Removed ${zipDiff.removed.length} signed file(s): ${zipDiff.removed.map((f) => f.name).join(', ')}`);
      if (severity === 'LOW') severity = 'MEDIUM';
    }
  }

  if (sizeDelta > 0 || suspiciousChunks.length > 0) {
    classifications.push('Appended payload');
    evidence.push(`Received package is +${sizeDelta} bytes larger than signed manifest (${suspiciousChunks.length} extra chunk(s)).`);
    if (severity === 'LOW' || severity === 'MEDIUM') severity = 'HIGH';
  } else if (sizeDelta < 0 || missingChunks.length > 0) {
    classifications.push('Truncation or corruption');
    evidence.push(`Received package is ${Math.abs(sizeDelta)} bytes smaller than signed manifest (${missingChunks.length} missing chunk(s)).`);
    if (severity === 'LOW') severity = 'MEDIUM';
  } else if (modifiedChunks.length > 0 && !zipDiff) {
    classifications.push('In-place binary patch');
    evidence.push(`${modifiedChunks.length} 64 KB chunk(s) modified at ${modifiedChunks.map((c) => c.hexRange).join(', ')} with identical total file size.`);
    severity = 'HIGH';
  }

  if (classifications.length === 0) {
    if (verdictResult?.ok) {
      classifications.push('No tampering detected');
      evidence.push('All SHA3-256 chunk hashes, ZIP entries, and PQC signatures match.');
      severity = 'LOW';
    } else {
      classifications.push('Integrity anomaly');
      evidence.push('Verification failed without matching a specific payload delta rule.');
      severity = 'MEDIUM';
    }
  }

  // E. Last-Known-Good Comparison
  let lkgDiff = null;
  if (lastKnownGood) {
    lkgDiff = {
      trustedVersion: lastKnownGood.version,
      receivedVersion: manifest?.version || 'Unknown',
      trustedKeyId: lastKnownGood.keyId,
      receivedKeyId: manifest?.keyId || 'Unknown',
      keyChanged: lastKnownGood.keyId !== manifest?.keyId,
      trustedAlgorithm: lastKnownGood.algorithm,
      receivedAlgorithm: manifest?.algorithm || 'Unknown',
      algorithmDowngraded: Boolean(lastKnownGood.algorithm?.startsWith('ML-DSA') && !manifest?.algorithm?.startsWith('ML-DSA'))
    };
  }

  return {
    analyzedAt: new Date().toISOString(),
    packageName: manifest?.packageName || 'Unknown',
    version: manifest?.version || 'Unknown',
    verdict: verdictResult?.verdict || 'UNKNOWN',
    receivedSize: fileBytes.length,
    expectedSize: manifest?.fileSize || 0,
    sizeDelta,
    receivedFileHash: computeSha3Hex(fileBytes),
    expectedFileHash: manifest?.fileHash || '',
    heatmap,
    zipDiff,
    classifications: [...new Set(classifications)],
    severity,
    evidence,
    lkgDiff
  };
}

