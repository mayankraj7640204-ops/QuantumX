import { getSupabaseClient } from './supabaseClient.js';

export async function getSessionUser() {
  const sb = getSupabaseClient();
  if (!sb) return null;
  const { data, error } = await sb.auth.getSession();
  if (error) return null;
  return data?.session?.user || null;
}

export async function fetchProfile(userId) {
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
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  return sb.from('crypto_keys').update(updates).eq('user_id', userId).eq('key_id', keyId);
}

export async function deleteKeyRecord(userId, keyId) {
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  return sb.from('crypto_keys').delete().eq('user_id', userId).eq('key_id', keyId);
}

export async function saveSignedPackageRecord(userId, manifest) {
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
  const sb = getSupabaseClient();
  if (!sb || !userId) return { error: null };
  await sb.from('crypto_keys').update({ status: 'active', trusted: true }).eq('user_id', userId).eq('key_id', keyId);
  return sb.from('revocation_records').delete().eq('user_id', userId).eq('key_id', keyId);
}

export async function saveMigrationPolicy(userId, { policyName, requiredAlgorithm, blockClassical, requireHybrid }) {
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

