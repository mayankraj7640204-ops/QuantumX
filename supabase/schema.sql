-- QuantumSeal Supabase Schema & Row Level Security Policies
-- Run this in your Supabase SQL Editor

create extension if not exists "pgcrypto";

-- 1. Profiles
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  email text not null default '',
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
create policy "Users can view own profile" on public.profiles for select using (auth.uid() = id);
create policy "Users can insert own profile" on public.profiles for insert with check (auth.uid() = id);
create policy "Users can update own profile" on public.profiles for update using (auth.uid() = id);

-- Auto-create profile on signup
create or replace function public.handle_new_user()
returns trigger as $$
begin
  insert into public.profiles (id, full_name, email)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'full_name', split_part(new.email, '@', 1)),
    coalesce(new.email, '')
  )
  on conflict (id) do nothing;
  return new;
end;
$$ language plpgsql security definer;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- 2. Crypto Keys (PUBLIC KEYS & METADATA ONLY - NEVER PRIVATE KEYS)
create table if not exists public.crypto_keys (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  label text not null default 'Release Key',
  algorithm text not null,
  key_id text not null,
  fingerprint text not null default '',
  public_key text not null,
  security_level text not null default '',
  quantum_safe boolean not null default true,
  trusted boolean not null default true,
  status text not null default 'active',
  created_at timestamptz not null default now()
);

alter table public.crypto_keys enable row level security;
create policy "Users manage own crypto_keys" on public.crypto_keys
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- 3. Signed Packages (MANIFEST METADATA ONLY - NEVER RAW FILES)
create table if not exists public.signed_packages (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  package_name text not null,
  version text not null,
  file_name text not null default '',
  file_size bigint not null default 0,
  file_hash text not null,
  algorithm text not null,
  hybrid_algorithm text,
  key_id text not null,
  manifest_json jsonb,
  created_at timestamptz not null default now()
);

alter table public.signed_packages enable row level security;
create policy "Users manage own signed_packages" on public.signed_packages
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- 4. Verification History
create table if not exists public.verification_history (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  package_name text not null,
  version text not null default '',
  verdict text not null,
  algorithm text not null,
  key_id text not null default '',
  quantum_readiness text not null default 'UNKNOWN',
  details text not null default '',
  created_at timestamptz not null default now()
);

alter table public.verification_history enable row level security;
create policy "Users manage own verification_history" on public.verification_history
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- 5. Security Events
create table if not exists public.security_events (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  event_type text not null,
  severity text not null,
  description text not null,
  created_at timestamptz not null default now()
);

alter table public.security_events enable row level security;
create policy "Users manage own security_events" on public.security_events
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- 6. Migration Policies
create table if not exists public.migration_policies (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  policy_name text not null,
  required_algorithm text not null,
  block_classical boolean not null default true,
  require_hybrid boolean not null default false,
  created_at timestamptz not null default now()
);

alter table public.migration_policies enable row level security;
create policy "Users manage own migration_policies" on public.migration_policies
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- 7. Revocation Records
create table if not exists public.revocation_records (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  key_id text not null,
  reason text not null,
  revocation_type text not null default 'compromised',
  revoked_at timestamptz not null default now()
);

alter table public.revocation_records enable row level security;
create policy "Users manage own revocation_records" on public.revocation_records
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

