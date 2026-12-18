-- Run AFTER schema.sql: adds the Super Admin role
alter table profiles drop constraint if exists profiles_role_check;
alter table profiles add constraint profiles_role_check check (role in ('employee','manager','super_admin'));
alter table profiles add column if not exists email text;
alter table profiles add column if not exists active boolean not null default true;
update profiles p set email=u.email from auth.users u where u.id=p.id;

create or replace function is_mgr() returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and role in ('manager','super_admin')) $$;
create or replace function is_super() returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and role='super_admin') $$;

create or replace function handle_new_user() returns trigger language plpgsql security definer set search_path=public as
$$ begin insert into profiles(id,name,email) values(new.id, coalesce(new.raw_user_meta_data->>'name', split_part(new.email,'@',1)), new.email); return new; end $$;

-- only super admins edit profiles (roles, access, names)
drop policy if exists p_mgr on profiles;
create policy p_super on profiles for all to authenticated using (is_super()) with check (is_super());

-- make yourself super admin (use your login email):
-- update profiles set role='super_admin' where email='YOU@EXAMPLE.COM';
