-- Krypton Sentinel: run this once in Supabase SQL Editor.
-- Keep RLS enabled and do not add anon/authenticated policies.
-- The Flask server writes/reads using SUPABASE_SERVICE_ROLE_KEY only.
create table if not exists public.visitor_sessions (
  session_id text primary key,
  ip_address text,
  country text,
  region text,
  city text,
  isp text,
  device text,
  browser text,
  operating_system text,
  user_agent text,
  page text,
  referrer text,
  language text,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now()
);
alter table public.visitor_sessions enable row level security;
revoke all on table public.visitor_sessions from anon, authenticated;
grant all on table public.visitor_sessions to service_role;
create index if not exists visitor_sessions_last_seen_idx
  on public.visitor_sessions (last_seen desc);

-- Preserve original first-seen timestamp on upsert updates.
create or replace function public.preserve_visitor_first_seen() returns trigger language plpgsql as $$ begin new.first_seen := old.first_seen; return new; end; $$;
drop trigger if exists visitor_sessions_preserve_first_seen on public.visitor_sessions;
create trigger visitor_sessions_preserve_first_seen before update on public.visitor_sessions for each row execute function public.preserve_visitor_first_seen();
