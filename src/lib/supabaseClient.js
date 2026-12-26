import { createClient } from '@supabase/supabase-js';

const URL_STORAGE_KEY = 'quantumseal_supabase_url';
const DEFAULT_PUBLISHABLE_KEY =
  import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
  'sb_publishable_5xlz2O-o_FLIcc-oAwh4tQ_Psn8Hgam';

export function getSupabaseUrl() {
  const envUrl = (import.meta.env.VITE_SUPABASE_URL || '').trim();
  if (envUrl && envUrl.startsWith('https://')) return envUrl;
  try {
    const stored = (localStorage.getItem(URL_STORAGE_KEY) || '').trim();
    if (stored && stored.startsWith('https://')) return stored;
  } catch {}
  return '';
}

export function setSupabaseUrlOverride(url) {
  const clean = (url || '').trim().replace(/\/+$/, '');
  if (!/^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(clean) && !clean.startsWith('https://')) {
    throw new Error('Enter a valid Supabase Project URL (e.g. https://xyzcompany.supabase.co)');
  }
  localStorage.setItem(URL_STORAGE_KEY, clean);
  return clean;
}

export function isSupabaseConfigured() {
  return Boolean(getSupabaseUrl() && DEFAULT_PUBLISHABLE_KEY);
}

let cachedClient = null;
let cachedUrl = '';

export function getSupabaseClient() {
  const url = getSupabaseUrl();
  if (!url || !DEFAULT_PUBLISHABLE_KEY) return null;
  if (cachedClient && cachedUrl === url) return cachedClient;
  cachedUrl = url;
  cachedClient = createClient(url, DEFAULT_PUBLISHABLE_KEY, {
    auth: {
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: true
    }
  });
  return cachedClient;
}

