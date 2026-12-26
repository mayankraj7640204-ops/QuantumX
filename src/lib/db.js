import { getSupabaseClient } from './supabaseClient.js';

const DEMO_USER_ID = 'demo-user';
const DEMO_DB_KEY = 'quantumseal_demo_db_v1';

function emptyDb() {
  return {
    keys: [],
    signedPackages: [],
    verifications: [],
    events: [],
    policies: [],
    revocations: []
  };
}

function readDemoDb() {
  try {
    return { ...emptyDb(), ...JSON.parse(localStorage.getItem(DEMO_DB_KEY) || '{}') };
  } catch {
    return emptyDb();
  }
}

function writeDemoDb(db) {
  localStorage.setItem(DEMO_DB_KEY, JSON.stringify(db));
}

export async function getSessionUser() {
  const sb = getSupabaseClient();
  if (!sb) return null;
  const { data, error } = await sb.auth.getSession();
  if (error) return null;
  return data?.session?.user || null;
}

export async function fetchProfile(userId) {
  if (userId === DEMO_USER_ID) {
    return { id: DEMO_USER_ID, full_name: 'Cryptora Demo', email: 'demo@quantumseal.local' };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return null;
  const { data, error } = await sb
    .from('profiles')
    .select('*')
    .eq('id', userId)
    .maybeSingle();
  if (error) return null;
  return data;
}

export async function fetchDashboardData(userId) {
  if (userId === DEMO_USER_ID) return readDemoDb();
  const sb = getSupabaseClient();
  if (!sb || !userId) {
    return {
      keys: [],
      signedPackages: [],
      verifications: [],
      events: [],
      policies: [],
      revocations: []
    };
  }

  const [keysRes, pkgRes, verRes, evtRes, polRes, revRes] = await Promise.all([
    sb.from('crypto_keys').select('*').eq('user_id', userId).order('created_at', { ascending: false }),
    sb.from('signed_packages').select('*').eq('user_id', userId).order('created_at', { ascending: false }),
    sb.from('verification_history').select('*').eq('user_id', userId).order('created_at', { ascending: false }),
    sb.from('security_events').select('*').eq('user_id', userId).order('created_at', { ascending: false }),
    sb.from('migration_policies').select('*').eq('user_id', userId).order('created_at', { ascending: false }),
    sb.from('revocation_records').select('*').eq('user_id', userId).order('revoked_at', { ascending: false })
  ]);

  return {
    keys: keysRes.data || [],
    signedPackages: pkgRes.data || [],
    verifications: verRes.data || [],
    events: evtRes.data || [],
    policies: polRes.data || [],
    revocations: revRes.data || []
  };
}

export async function savePublicKeyRecord(userId, keyMeta) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.keys.unshift({
      id: `demo-key-${Date.now()}`,
      user_id: DEMO_USER_ID,
      label: keyMeta.label,
      algorithm: keyMeta.algorithm,
      key_id: keyMeta.keyId,
      fingerprint: keyMeta.fingerprint,
      public_key: keyMeta.publicKeyHex,
      security_level: keyMeta.standard,
      quantum_safe: keyMeta.quantumSafe,
      trusted: keyMeta.trusted !== false,
      status: 'active',
      created_at: new Date().toISOString()
    });
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  // CRITICAL: Only public key & metadata are stored; private keys NEVER leave browser.
  return sb.from('crypto_keys').insert({
    user_id: userId,
    label: keyMeta.label,
    algorithm: keyMeta.algorithm,
    key_id: keyMeta.keyId,
    fingerprint: keyMeta.fingerprint,
    public_key: keyMeta.publicKeyHex,
    security_level: keyMeta.standard,
    quantum_safe: keyMeta.quantumSafe,
    trusted: keyMeta.trusted !== false,
    status: 'active'
  });
}

export async function updateKeyStatusRecord(userId, keyId, updates) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.keys = db.keys.map((k) => (k.key_id === keyId ? { ...k, ...updates } : k));
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  return sb.from('crypto_keys').update(updates).eq('user_id', userId).eq('key_id', keyId);
}

export async function deleteKeyRecord(userId, keyId) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.keys = db.keys.filter((k) => k.key_id !== keyId);
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  return sb.from('crypto_keys').delete().eq('user_id', userId).eq('key_id', keyId);
}

export async function saveSignedPackageRecord(userId, manifest) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.signedPackages.unshift({
      id: `demo-pkg-${Date.now()}`,
      user_id: DEMO_USER_ID,
      package_name: manifest.packageName,
      version: manifest.version,
      file_name: manifest.fileName,
      file_size: manifest.fileSize,
      file_hash: manifest.fileHash,
      algorithm: manifest.algorithm,
      hybrid_algorithm: manifest.hybridAlgorithm || null,
      key_id: manifest.keyId,
      manifest_json: manifest,
      created_at: new Date().toISOString()
    });
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  return sb.from('signed_packages').insert({
    user_id: userId,
    package_name: manifest.packageName,
    version: manifest.version,
    file_name: manifest.fileName,
    file_size: manifest.fileSize,
    file_hash: manifest.fileHash,
    algorithm: manifest.algorithm,
    hybrid_algorithm: manifest.hybridAlgorithm || null,
    key_id: manifest.keyId,
    manifest_json: manifest
  });
}

export async function saveVerificationRecord(userId, { packageName, version, verdict, algorithm, keyId, quantumReadiness, details }) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.verifications.unshift({
      id: `demo-ver-${Date.now()}`,
      user_id: DEMO_USER_ID,
      package_name: packageName,
      version: version || '',
      verdict,
      algorithm: algorithm || 'UNKNOWN',
      key_id: keyId || '',
      quantum_readiness: quantumReadiness || 'UNKNOWN',
      details: details || '',
      created_at: new Date().toISOString()
    });
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  return sb.from('verification_history').insert({
    user_id: userId,
    package_name: packageName,
    version: version || '',
    verdict,
    algorithm: algorithm || 'UNKNOWN',
    key_id: keyId || '',
    quantum_readiness: quantumReadiness || 'UNKNOWN',
    details: details || ''
  });
}

export async function saveSecurityEvent(userId, { eventType, severity, description }) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.events.unshift({
      id: `demo-evt-${Date.now()}`,
      user_id: DEMO_USER_ID,
      event_type: eventType,
      severity,
      description,
      created_at: new Date().toISOString()
    });
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  return sb.from('security_events').insert({
    user_id: userId,
    event_type: eventType,
    severity,
    description
  });
}

export async function saveRevocationRecord(userId, { keyId, reason, revocationType }) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.keys = db.keys.map((k) => (k.key_id === keyId ? { ...k, status: 'revoked', trusted: false } : k));
    db.revocations.unshift({
      id: `demo-rev-${Date.now()}`,
      user_id: DEMO_USER_ID,
      key_id: keyId,
      reason,
      revocation_type: revocationType || 'compromised',
      revoked_at: new Date().toISOString()
    });
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  await sb.from('crypto_keys').update({ status: 'revoked', trusted: false }).eq('user_id', userId).eq('key_id', keyId);
  return sb.from('revocation_records').insert({
    user_id: userId,
    key_id: keyId,
    reason,
    revocation_type: revocationType || 'compromised'
  });
}

export async function removeRevocationRecord(userId, keyId) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.keys = db.keys.map((k) => (k.key_id === keyId ? { ...k, status: 'active', trusted: true } : k));
    db.revocations = db.revocations.filter((r) => r.key_id !== keyId);
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  await sb.from('crypto_keys').update({ status: 'active', trusted: true }).eq('user_id', userId).eq('key_id', keyId);
  return sb.from('revocation_records').delete().eq('user_id', userId).eq('key_id', keyId);
}

export async function saveMigrationPolicy(userId, { policyName, requiredAlgorithm, blockClassical, requireHybrid }) {
  if (userId === DEMO_USER_ID) {
    const db = readDemoDb();
    db.policies.unshift({
      id: `demo-pol-${Date.now()}`,
      user_id: DEMO_USER_ID,
      policy_name: policyName,
      required_algorithm: requiredAlgorithm,
      block_classical: Boolean(blockClassical),
      require_hybrid: Boolean(requireHybrid),
      created_at: new Date().toISOString()
    });
    writeDemoDb(db);
    return { error: null };
  }
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  return sb.from('migration_policies').insert({
    user_id: userId,
    policy_name: policyName,
    required_algorithm: requiredAlgorithm,
    block_classical: Boolean(blockClassical),
    require_hybrid: Boolean(requireHybrid)
  });
}

