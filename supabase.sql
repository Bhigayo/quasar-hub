-- =====================================================================
-- Quasar Muslim Community hub — database setup (Supabase)
-- Paste this whole file into Supabase > SQL Editor > New query > Run.
-- Before running, change the passcode on the LAST line.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- Tables ----------
create table if not exists outreaches (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) between 2 and 120),
  date date,
  location text,
  description text,
  target numeric not null default 0 check (target >= 0),
  status text not null default 'upcoming' check (status in ('upcoming','ongoing','completed')),
  cover text,
  created_at timestamptz not null default now()
);

create table if not exists contributions (
  id uuid primary key default gen_random_uuid(),
  outreach_id uuid not null references outreaches on delete cascade,
  name text,
  amount numeric not null check (amount > 0),
  show_name boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists expenses (
  id uuid primary key default gen_random_uuid(),
  outreach_id uuid not null references outreaches on delete cascade,
  item text not null,
  amount numeric not null check (amount > 0),
  created_at timestamptz not null default now()
);

create table if not exists volunteers (
  id uuid primary key default gen_random_uuid(),
  outreach_id uuid not null references outreaches on delete cascade,
  name text not null check (char_length(name) between 1 and 60),
  created_at timestamptz not null default now()
);

create table if not exists suggestions (
  id uuid primary key default gen_random_uuid(),
  body text not null check (char_length(body) between 3 and 1000),
  name text check (name is null or char_length(name) <= 60),
  status text not null default 'new' check (status in ('new','noted','planned','done')),
  created_at timestamptz not null default now()
);

create table if not exists photos (
  id uuid primary key default gen_random_uuid(),
  outreach_id uuid references outreaches on delete set null,
  path text not null,
  caption text check (caption is null or char_length(caption) <= 200),
  uploader text check (uploader is null or char_length(uploader) <= 60),
  approved boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists settings (
  key text primary key,
  value text not null
);

alter table outreaches add column if not exists cover text;

-- ---------- Row level security ----------
-- Members never sign in. They can READ public things and ADD volunteers,
-- suggestions and (unapproved) photos. Everything else goes through the
-- passcode-checked functions further down.
alter table outreaches    enable row level security;
alter table contributions enable row level security;  -- no policies: hidden
alter table expenses      enable row level security;
alter table volunteers    enable row level security;
alter table suggestions   enable row level security;
alter table photos        enable row level security;
alter table settings      enable row level security;  -- no policies: hidden

drop policy if exists "read outreaches" on outreaches;
create policy "read outreaches" on outreaches for select to anon, authenticated using (true);

drop policy if exists "read expenses" on expenses;
create policy "read expenses" on expenses for select to anon, authenticated using (true);

drop policy if exists "read volunteers" on volunteers;
create policy "read volunteers" on volunteers for select to anon, authenticated using (true);
drop policy if exists "add volunteer" on volunteers;
create policy "add volunteer" on volunteers for insert to anon, authenticated with check (true);

drop policy if exists "add suggestion" on suggestions;
create policy "add suggestion" on suggestions for insert to anon, authenticated with check (status = 'new');

drop policy if exists "read approved photos" on photos;
create policy "read approved photos" on photos for select to anon, authenticated using (approved);
drop policy if exists "add photo" on photos;
create policy "add photo" on photos for insert to anon, authenticated with check (approved = false);

-- ---------- Photo storage ----------
insert into storage.buckets (id, name, public) values ('photos', 'photos', true)
on conflict (id) do nothing;

drop policy if exists "qmc upload photos" on storage.objects;
create policy "qmc upload photos" on storage.objects for insert to anon, authenticated
  with check (bucket_id = 'photos');

-- ---------- Public functions ----------
-- Totals per outreach. Individual amounts stay hidden; only names of people
-- who ticked "show my name" are returned.
create or replace function public_totals()
returns table (outreach_id uuid, raised numeric, gifts bigint, supporters text[])
language sql stable security definer set search_path = public as $$
  select c.outreach_id,
         sum(c.amount),
         count(*),
         coalesce(array_agg(c.name order by c.created_at)
                  filter (where c.show_name and c.name is not null and c.name <> ''), '{}')
  from contributions c
  group by c.outreach_id;
$$;

-- "You said, we did": suggestions the excos marked planned or done (no names).
create or replace function public_wins()
returns table (body text, status text, created_at timestamptz)
language sql stable security definer set search_path = public as $$
  select body, status, created_at from suggestions
  where status in ('planned','done')
  order by created_at desc limit 30;
$$;

-- ---------- Exco (passcode) functions ----------
create or replace function admin_check(p_pass text)
returns boolean language plpgsql volatile security definer set search_path = public, extensions as $$
declare ok boolean;
begin
  select exists(select 1 from settings where key = 'passcode' and value = crypt(p_pass, value)) into ok;
  if not ok then perform pg_sleep(1); end if;  -- slows down guessing
  return ok;
end $$;

create or replace function admin_save_outreach(p_pass text, o jsonb)
returns uuid language plpgsql security definer set search_path = public as $$
declare v_id uuid;
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  if coalesce(o->>'id','') = '' then
    insert into outreaches (title, date, location, description, target, status, cover)
    values (o->>'title', nullif(o->>'date','')::date, o->>'location', o->>'description',
            coalesce(nullif(o->>'target','')::numeric, 0), coalesce(nullif(o->>'status',''), 'upcoming'),
            nullif(o->>'cover',''))
    returning id into v_id;
  else
    update outreaches set
      title = o->>'title', date = nullif(o->>'date','')::date, location = o->>'location',
      description = o->>'description', target = coalesce(nullif(o->>'target','')::numeric, 0),
      status = coalesce(nullif(o->>'status',''), 'upcoming'), cover = nullif(o->>'cover','')
    where id = (o->>'id')::uuid returning id into v_id;
  end if;
  return v_id;
end $$;

create or replace function admin_delete_outreach(p_pass text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  delete from outreaches where id = p_id;
end $$;

create or replace function admin_add_contribution(p_pass text, p_outreach uuid, p_name text, p_amount numeric, p_show boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  insert into contributions (outreach_id, name, amount, show_name)
  values (p_outreach, nullif(trim(p_name),''), p_amount, coalesce(p_show,false));
end $$;

create or replace function admin_list_contributions(p_pass text, p_outreach uuid)
returns setof contributions language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  return query select * from contributions where outreach_id = p_outreach order by created_at desc;
end $$;

create or replace function admin_delete_contribution(p_pass text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  delete from contributions where id = p_id;
end $$;

create or replace function admin_add_expense(p_pass text, p_outreach uuid, p_item text, p_amount numeric)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  insert into expenses (outreach_id, item, amount) values (p_outreach, p_item, p_amount);
end $$;

create or replace function admin_delete_expense(p_pass text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  delete from expenses where id = p_id;
end $$;

create or replace function admin_list_suggestions(p_pass text)
returns setof suggestions language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  return query select * from suggestions order by created_at desc;
end $$;

create or replace function admin_set_suggestion(p_pass text, p_id uuid, p_status text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  update suggestions set status = p_status where id = p_id;
end $$;

create or replace function admin_delete_suggestion(p_pass text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  delete from suggestions where id = p_id;
end $$;

create or replace function admin_pending_photos(p_pass text)
returns setof photos language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  return query select * from photos where not approved order by created_at;
end $$;

-- approve = true publishes it; approve = false removes it from the app
-- (works for approved photos too, so excos can take any photo down).
create or replace function admin_review_photo(p_pass text, p_id uuid, p_approve boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  if p_approve then update photos set approved = true where id = p_id;
  else delete from photos where id = p_id; end if;
end $$;

create or replace function admin_set_passcode(p_pass text, p_new text)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  if not admin_check(p_pass) then raise exception 'Wrong passcode'; end if;
  if char_length(p_new) < 6 then raise exception 'Use at least 6 characters'; end if;
  update settings set value = crypt(p_new, gen_salt('bf')) where key = 'passcode';
end $$;

-- ---------- Set the first exco passcode (CHANGE THIS before running) ----------
insert into settings (key, value)
values ('passcode', extensions.crypt('change-me-now', extensions.gen_salt('bf')))
on conflict (key) do update set value = excluded.value;
