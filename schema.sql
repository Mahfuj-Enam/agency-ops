-- AgencyOps: run once in Supabase → SQL Editor
create table profiles(
  id uuid primary key references auth.users on delete cascade,
  name text, role text not null default 'employee' check (role in ('employee','manager')),
  dept text default '—', mods text[] default '{}');
create table docs(
  col text not null, id text not null, data jsonb not null default '{}',
  primary key (col, id));
alter table profiles enable row level security;
alter table docs enable row level security;

create function is_mgr() returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and role='manager') $$;
create function has_mod(m text) returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and m=any(mods)) $$;

-- every new login gets an employee profile
create function handle_new_user() returns trigger language plpgsql security definer set search_path=public as
$$ begin insert into profiles(id,name) values(new.id, coalesce(new.raw_user_meta_data->>'name', split_part(new.email,'@',1))); return new; end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function handle_new_user();

create policy p_read on profiles for select to authenticated using (true);
create policy p_mgr  on profiles for all    to authenticated using (is_mgr()) with check (is_mgr());

-- who may touch which data (w = true for writes)
create function can_doc(c text, d jsonb, w boolean) returns boolean language sql security definer stable set search_path=public as $$
  select case
    when is_mgr() then true
    when split_part(c,'/',1) in ('attendance','requests') then split_part(c,'/',2)=auth.uid()::text
    when split_part(c,'/',1)='decisions' then not w and split_part(c,'/',2)=auth.uid()::text
    when c='tasks'   then has_mod('tasks_all') or d->>'who'=auth.uid()::text
    when c='clients' then not w and has_mod('clients')
    else false end $$;   -- 'fin' (invoices, bills, budgets, payments) = managers only
create policy d_sel on docs for select to authenticated using (can_doc(col,data,false));
create policy d_ins on docs for insert to authenticated with check (can_doc(col,data,true));
create policy d_upd on docs for update to authenticated using (can_doc(col,data,true)) with check (can_doc(col,data,true));
create policy d_del on docs for delete to authenticated using (can_doc(col,data,true));

alter publication supabase_realtime add table docs, profiles;

-- AFTER you create your own user in Authentication → Users, make yourself manager:
-- update profiles set role='manager' where id=(select id from auth.users where email='YOU@EXAMPLE.COM');
