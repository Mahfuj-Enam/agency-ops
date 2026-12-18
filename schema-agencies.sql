-- Run AFTER schema.sql and schema-superadmin.sql: adds the 4 agencies under Agency OPS
create table agencies(id uuid primary key default gen_random_uuid(), name text not null unique);
insert into agencies(name) values ('NextRns'),('Doctorkoi'),('Renssoft Solutions Ltd.'),('BD box');
alter table profiles add column agency_id uuid references agencies(id);
alter table docs add column agency_id uuid references agencies(id);
alter table agencies enable row level security;

create function my_agency() returns uuid language sql security definer stable set search_path=public as
$$ select agency_id from profiles where id=auth.uid() $$;

create policy a_read  on agencies for select to authenticated using (is_super() or id=my_agency());
create policy a_super on agencies for all    to authenticated using (is_super()) with check (is_super());

-- people only see their own agency's profiles (Super Admin sees all)
drop policy p_read on profiles;
create policy p_read on profiles for select to authenticated using (is_super() or id=auth.uid() or agency_id=my_agency());

-- data is locked to the agency; Super Admin can work in any agency
drop policy d_sel on docs; drop policy d_ins on docs; drop policy d_upd on docs; drop policy d_del on docs;
create policy d_sel on docs for select to authenticated using (can_doc(col,data,false) and (is_super() or agency_id=my_agency()));
create policy d_ins on docs for insert to authenticated with check (can_doc(col,data,true) and (is_super() or agency_id=my_agency()));
create policy d_upd on docs for update to authenticated using (can_doc(col,data,true) and (is_super() or agency_id=my_agency())) with check (can_doc(col,data,true) and (is_super() or agency_id=my_agency()));
create policy d_del on docs for delete to authenticated using (can_doc(col,data,true) and (is_super() or agency_id=my_agency()));

-- put your existing users into an agency (repeat per person/agency), e.g.:
-- update profiles set agency_id=(select id from agencies where name='NextRns') where email='someone@example.com';
