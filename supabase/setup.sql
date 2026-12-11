-- =====================================================================
-- Secret Santa — Supabase setup
-- Paste this whole file into Supabase → SQL Editor → "Run".
-- It is safe to run on a fresh project. Running it again RESETS EVERYTHING.
--
-- Design: the tables are not reachable from the internet at all (RLS on,
-- no policies, no grants). The page talks only to the functions below.
-- Pairings and chat messages are stored ENCRYPTED by the browsers: this
-- database never sees who-gives-to-whom in clear text.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

drop schema if exists santa_private cascade;
drop table if exists public.messages, public.checks, public.channels,
  public.envelopes, public.exclusions, public.participants, public.settings cascade;

create schema santa_private;
revoke all on schema santa_private from public, anon, authenticated;

-- ---------------------------------------------------------------- tables

create table public.settings (
  id               int primary key default 1 check (id = 1),
  title            text not null default 'Secret Santa 🎅',
  info             text not null default '',
  admin_hash       text,
  status           text not null default 'open' check (status in ('open', 'closed', 'drawn')),
  draw_count       int  not null default 0,
  drawn_at         timestamptz,
  verifier_pub     jsonb,
  verifier_priv_enc jsonb,
  verifier_fpr     text,
  sealed_log       jsonb
);
insert into public.settings default values;

create table public.participants (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  pubkey      jsonb not null,
  token_hash  text not null,
  created_at  timestamptz not null default now()
);
create unique index participants_name_uq on public.participants (lower(name));

create table public.exclusions (
  a uuid not null references public.participants on delete cascade,
  b uuid not null references public.participants on delete cascade,
  primary key (a, b),
  check (a < b)
);

-- One encrypted envelope per participant per role. Only that participant's key opens it.
create table public.envelopes (
  participant_id uuid not null references public.participants on delete cascade,
  role           text not null check (role in ('giver', 'receiver')),
  payload        jsonb not null,
  primary key (participant_id, role)
);

-- Chat channels are identified only by sha256(secret channel id): unlinkable to people.
create table public.channels (hash text primary key);

-- Anonymous confirmations written by participants' browsers after they reveal.
create table public.checks (
  channel_hash text not null references public.channels on delete cascade,
  role         text not null check (role in ('giver', 'receiver')),
  ok           boolean not null,
  primary key (channel_hash, role)
);

create table public.messages (
  id           bigserial primary key,
  channel_hash text not null references public.channels on delete cascade,
  sender_role  text not null check (sender_role in ('giver', 'receiver')),
  payload      jsonb not null,
  created_at   timestamptz not null default now()
);
create index messages_channel_idx on public.messages (channel_hash, id);

do $$
declare t text;
begin
  foreach t in array array['settings','participants','exclusions','envelopes','channels','checks','messages'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated, public', t);
  end loop;
end $$;
revoke all on sequence public.messages_id_seq from anon, authenticated, public;

-- ---------------------------------------------------------------- private helpers

create function santa_private.sha(t text) returns text
language sql immutable set search_path = extensions, pg_temp
as $$ select encode(extensions.digest(t, 'sha256'), 'hex') $$;

create function santa_private.require_admin(p_pw text) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
declare h text;
begin
  select admin_hash into h from settings where id = 1;
  if h is null then raise exception 'Password admin non ancora impostata.'; end if;
  if p_pw is null or extensions.crypt(p_pw, h) <> h then
    raise exception 'Password admin errata.';
  end if;
end $$;

create function santa_private.require_participant(p_id uuid, p_token text) returns text
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
declare n text;
begin
  select name into n from participants
   where id = p_id and token_hash = santa_private.sha(coalesce(p_token, ''));
  if n is null then raise exception 'Partecipante non trovato (forse sei stato rimosso?).'; end if;
  return n;
end $$;

create function santa_private.status() returns text
language sql stable security definer set search_path = public, pg_temp
as $$ select status from settings where id = 1 $$;

revoke all on all functions in schema santa_private from public, anon, authenticated;

-- ---------------------------------------------------------------- public API

-- Public overview: names of who joined + anonymous verification summary.
create function public.get_state() returns jsonb
language sql stable security definer set search_path = public, pg_temp
as $$
  select jsonb_build_object(
    'title', s.title, 'info', s.info, 'status', s.status,
    'draw_count', s.draw_count, 'drawn_at', s.drawn_at,
    'admin_ready', s.admin_hash is not null,
    'verifier_fpr', s.verifier_fpr,
    'participants', coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name) order by p.created_at)
                              from participants p), '[]'::jsonb),
    'proof', jsonb_build_object(
      'channels',       (select count(*) from channels),
      'giver_checks',   (select count(*) from checks where role = 'giver'),
      'receiver_checks',(select count(*) from checks where role = 'receiver'),
      'bad_checks',     (select count(*) from checks where not ok),
      'complete',       (select count(*) from (select channel_hash from checks group by channel_hash having count(*) = 2) c)
    ))
  from settings s where s.id = 1
$$;

create function public.join_santa(p_name text, p_pubkey jsonb, p_token text) returns uuid
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
declare new_id uuid; clean text := btrim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g'));
begin
  if santa_private.status() <> 'open' then raise exception 'Le iscrizioni sono chiuse.'; end if;
  if length(clean) < 1 or length(clean) > 40 then raise exception 'Il nome deve avere tra 1 e 40 caratteri.'; end if;
  if (select count(*) from participants) >= 60 then raise exception 'Troppi partecipanti.'; end if;
  if jsonb_typeof(p_pubkey->'x') <> 'string' or jsonb_typeof(p_pubkey->'y') <> 'string' then
    raise exception 'Chiave non valida.';
  end if;
  if length(coalesce(p_token, '')) < 20 then raise exception 'Token non valido.'; end if;
  begin
    insert into participants (name, pubkey, token_hash)
    values (clean, jsonb_build_object('kty','EC','crv','P-256','x',p_pubkey->>'x','y',p_pubkey->>'y'),
            santa_private.sha(p_token))
    returning id into new_id;
  exception when unique_violation then
    raise exception 'Questo nome è già stato usato. Aggiungi l''iniziale del cognome.';
  end;
  return new_id;
end $$;

-- A participant's own data: their name and (after the draw) their two encrypted envelopes.
create function public.my_data(p_id uuid, p_token text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions, pg_temp
as $$
declare n text;
begin
  n := santa_private.require_participant(p_id, p_token);
  return jsonb_build_object(
    'name', n,
    'giver',    (select payload from envelopes where participant_id = p_id and role = 'giver'),
    'receiver', (select payload from envelopes where participant_id = p_id and role = 'receiver'));
end $$;

-- Anonymous confirmation: "my channel exists, and (as giver) I did not draw myself".
-- Stores no participant reference and no timestamp.
create function public.post_check(p_id uuid, p_token text, p_channel text, p_role text, p_ok boolean) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
declare hsh text := santa_private.sha(coalesce(p_channel, ''));
begin
  perform santa_private.require_participant(p_id, p_token);
  if not exists (select 1 from channels where hash = hsh) then raise exception 'Canale sconosciuto.'; end if;
  insert into checks (channel_hash, role, ok) values (hsh, p_role, coalesce(p_ok, false))
  on conflict do nothing;
end $$;

-- Chat: knowing the secret channel id is the permission. Content is encrypted client-side.
create function public.send_message(p_channel text, p_role text, p_payload jsonb) returns bigint
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
declare hsh text := santa_private.sha(coalesce(p_channel, '')); new_id bigint;
begin
  if santa_private.status() <> 'drawn' then raise exception 'L''estrazione non è ancora stata fatta.'; end if;
  if not exists (select 1 from channels where hash = hsh) then raise exception 'Canale sconosciuto.'; end if;
  if length(p_payload::text) > 12000 then raise exception 'Messaggio troppo lungo.'; end if;
  if (select count(*) from messages where channel_hash = hsh and created_at > now() - interval '1 minute') >= 20 then
    raise exception 'Troppi messaggi, aspetta un attimo.';
  end if;
  insert into messages (channel_hash, sender_role, payload) values (hsh, p_role, p_payload)
  returning id into new_id;
  return new_id;
end $$;

create function public.get_messages(p_channel text, p_after bigint default 0) returns jsonb
language sql stable security definer set search_path = public, extensions, pg_temp
as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', m.id, 'role', m.sender_role, 'payload', m.payload,
                                               'created_at', m.created_at) order by m.id), '[]'::jsonb)
  from (select * from messages
         where channel_hash = santa_private.sha(coalesce(p_channel, '')) and id > coalesce(p_after, 0)
         order by id limit 500) m
$$;

-- ---------------------------------------------------------------- verifier

create function public.verifier_register(p_pub jsonb, p_priv_enc jsonb, p_fpr text) returns void
language plpgsql security definer set search_path = public, pg_temp
as $$
begin
  if (select verifier_pub from settings where id = 1) is not null then
    raise exception 'Un verificatore è già registrato.';
  end if;
  if santa_private.status() = 'drawn' then raise exception 'L''estrazione è già stata fatta.'; end if;
  update settings set verifier_pub = p_pub, verifier_priv_enc = p_priv_enc, verifier_fpr = p_fpr where id = 1;
end $$;

-- Everything here is encrypted with the verifier's password/key.
create function public.verifier_data() returns jsonb
language sql stable security definer set search_path = public, pg_temp
as $$
  select jsonb_build_object('fpr', verifier_fpr, 'priv_enc', verifier_priv_enc, 'sealed_log', sealed_log,
                            'drawn_at', drawn_at, 'draw_count', draw_count, 'status', status)
  from settings where id = 1
$$;

-- Channel hashes + anonymous checks, so the verifier can match them against the sealed log.
create function public.verifier_checks() returns jsonb
language sql stable security definer set search_path = public, pg_temp
as $$
  select coalesce(jsonb_agg(jsonb_build_object('hash', c.hash,
           'giver',    (select ok from checks k where k.channel_hash = c.hash and k.role = 'giver'),
           'receiver', (select ok from checks k where k.channel_hash = c.hash and k.role = 'receiver'))), '[]'::jsonb)
  from channels c
$$;

-- ---------------------------------------------------------------- admin

-- First call sets the admin password; later calls check it.
create function public.admin_login(p_pw text) returns text
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
begin
  if (select admin_hash from settings where id = 1) is null then
    if length(coalesce(p_pw, '')) < 8 then raise exception 'La password deve avere almeno 8 caratteri.'; end if;
    update settings set admin_hash = extensions.crypt(p_pw, extensions.gen_salt('bf', 10)) where id = 1;
    return 'created';
  end if;
  perform santa_private.require_admin(p_pw);
  return 'ok';
end $$;

create function public.admin_state(p_pw text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions, pg_temp
as $$
begin
  perform santa_private.require_admin(p_pw);
  return (select jsonb_build_object(
    'title', s.title, 'info', s.info, 'status', s.status, 'draw_count', s.draw_count, 'drawn_at', s.drawn_at,
    'verifier_pub', s.verifier_pub, 'verifier_fpr', s.verifier_fpr,
    'participants', coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'pubkey', p.pubkey,
                                'created_at', p.created_at) order by p.created_at) from participants p), '[]'::jsonb),
    'exclusions', coalesce((select jsonb_agg(jsonb_build_array(e.a, e.b)) from exclusions e), '[]'::jsonb))
  from settings s where s.id = 1);
end $$;

create function public.admin_update_info(p_pw text, p_title text, p_info text) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
begin
  perform santa_private.require_admin(p_pw);
  update settings set title = left(coalesce(nullif(btrim(p_title), ''), 'Secret Santa 🎅'), 80),
                      info = left(coalesce(p_info, ''), 2000) where id = 1;
end $$;

create function public.admin_set_status(p_pw text, p_status text) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
begin
  perform santa_private.require_admin(p_pw);
  if p_status not in ('open', 'closed') then raise exception 'Stato non valido.'; end if;
  if santa_private.status() = 'drawn' then raise exception 'Estrazione già fatta: annullala prima.'; end if;
  update settings set status = p_status where id = 1;
end $$;

create function public.admin_remove(p_pw text, p_id uuid) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
begin
  perform santa_private.require_admin(p_pw);
  if santa_private.status() = 'drawn' then raise exception 'Estrazione già fatta: annullala prima.'; end if;
  delete from participants where id = p_id;
end $$;

create function public.admin_set_exclusion(p_pw text, p_a uuid, p_b uuid, p_on boolean) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
begin
  perform santa_private.require_admin(p_pw);
  if santa_private.status() = 'drawn' then raise exception 'Estrazione già fatta: annullala prima.'; end if;
  if p_a = p_b then raise exception 'Scegli due persone diverse.'; end if;
  if p_on then
    insert into exclusions (a, b) values (least(p_a, p_b), greatest(p_a, p_b)) on conflict do nothing;
  else
    delete from exclusions where a = least(p_a, p_b) and b = greatest(p_a, p_b);
  end if;
end $$;

-- Stores the encrypted result of a draw computed in the admin's browser.
-- p_envelopes: [{participant_id, role, payload}], p_channels: ["sha256 hex", ...]
create function public.admin_draw(p_pw text, p_envelopes jsonb, p_channels jsonb, p_sealed jsonb) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
declare n int; v_has boolean;
begin
  perform santa_private.require_admin(p_pw);
  if santa_private.status() <> 'closed' then raise exception 'Chiudi prima le iscrizioni.'; end if;
  select count(*) into n from participants;
  if n < 2 then raise exception 'Servono almeno 2 partecipanti.'; end if;
  select verifier_pub is not null into v_has from settings where id = 1;
  if v_has and p_sealed is null then raise exception 'Manca il registro sigillato per il verificatore.'; end if;
  if jsonb_array_length(p_channels) <> n
     or (select count(distinct x) from jsonb_array_elements_text(p_channels) x) <> n then
    raise exception 'Numero di canali non valido.';
  end if;

  delete from envelopes; delete from channels;  -- (cascade clears checks/messages)
  insert into channels (hash) select x from jsonb_array_elements_text(p_channels) x;
  insert into envelopes (participant_id, role, payload)
    select e.participant_id, e.role, e.payload
    from jsonb_to_recordset(p_envelopes) as e(participant_id uuid, role text, payload jsonb);
  if (select count(*) from envelopes) <> 2 * n then
    raise exception 'Buste incomplete: la lista dei partecipanti è cambiata? Ricarica e riprova.';
  end if;

  update settings set status = 'drawn', draw_count = draw_count + 1, drawn_at = now(),
                      sealed_log = p_sealed where id = 1;
end $$;

-- Undo a draw (everyone will see the draw counter go up on the next draw).
create function public.admin_reset_draw(p_pw text) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
begin
  perform santa_private.require_admin(p_pw);
  delete from envelopes; delete from channels;
  update settings set status = 'closed', drawn_at = null, sealed_log = null where id = 1;
end $$;

create function public.admin_reset_verifier(p_pw text) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp
as $$
begin
  perform santa_private.require_admin(p_pw);
  if santa_private.status() = 'drawn' then raise exception 'Estrazione già fatta: annullala prima.'; end if;
  update settings set verifier_pub = null, verifier_priv_enc = null, verifier_fpr = null where id = 1;
end $$;

-- ---------------------------------------------------------------- grants

do $$
declare f text;
begin
  foreach f in array array[
    'get_state()', 'join_santa(text,jsonb,text)', 'my_data(uuid,text)',
    'post_check(uuid,text,text,text,boolean)', 'send_message(text,text,jsonb)', 'get_messages(text,bigint)',
    'verifier_register(jsonb,jsonb,text)', 'verifier_data()', 'verifier_checks()',
    'admin_login(text)', 'admin_state(text)', 'admin_update_info(text,text,text)', 'admin_set_status(text,text)',
    'admin_remove(text,uuid)', 'admin_set_exclusion(text,uuid,uuid,boolean)',
    'admin_draw(text,jsonb,jsonb,jsonb)', 'admin_reset_draw(text)', 'admin_reset_verifier(text)'] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

notify pgrst, 'reload schema';
