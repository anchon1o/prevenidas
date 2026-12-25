-- ¡Prevenidas! · esquema para el proyecto Supabase "cousas" (prefijo prev_)
-- Non crea nada fóra de prev_ nin pon disparadores en auth.users.
-- Pégalo entero en Supabase > SQL Editor > New query y pulsa Run.

-- 1) Perfiles: una fila por cuenta (regidor/a o admin)
create table if not exists public.prev_perfiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  nome text default '',
  rol text not null default 'regidor' check (rol in ('admin','regidor')),
  creado timestamptz default now()
);

create or replace function public.prev_es_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.prev_perfiles where id = auth.uid() and rol = 'admin');
$$;

-- ¿Tiene perfil de ¡Prevenidas!? (las cuentas de otras apps no lo tienen)
create or replace function public.prev_es_membro() returns boolean
language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.prev_perfiles where id = auth.uid());
$$;

-- Sen disparador en auth.users: o proxecto compárteno outras apps.
-- O perfil créao prev_entrar() cando alguén entra en ¡Prevenidas! (ver máis abaixo).

-- Convites por correo (para contas que xa existían noutra app ou aínda non existen)
create table if not exists public.prev_convites (
  email text not null,
  producion text,            -- null = só acceso á app; con valor = tamén membro desa produción
  convida uuid references auth.users(id) on delete set null default auth.uid(),
  creado timestamptz default now()
);
create unique index if not exists prev_convites_uq on public.prev_convites (lower(email), coalesce(producion,''));

-- 2) Óperas (partitura común)
create table if not exists public.prev_operas (
  id text primary key,
  datos jsonb not null,
  autor uuid references auth.users(id) default auth.uid(),
  actualizado timestamptz default now()
);

-- 3) Producciones (cada montaje)
create table if not exists public.prev_producions (
  id text primary key,
  opera text not null references public.prev_operas(id) on delete cascade,
  owner uuid not null references auth.users(id) default auth.uid(),
  datos jsonb not null,
  codigo text unique,
  actualizado timestamptz default now()
);

-- 4) Otras cuentas que pueden editar una producción (ayudantes de regiduría…)
create table if not exists public.prev_membros (
  producion text references public.prev_producions(id) on delete cascade,
  usuario uuid references auth.users(id) on delete cascade,
  primary key (producion, usuario)
);

create or replace function public.prev_puede(p text) returns boolean
language sql stable security definer set search_path = public as $$
  select public.prev_es_admin()
      or (public.prev_es_membro() and exists(select 1 from public.prev_producions where id = p and owner = auth.uid()))
      or exists(select 1 from public.prev_membros where producion = p and usuario = auth.uid());
$$;

-- 5) Estado en directo de la función (lo que ven los camerinos)
create table if not exists public.prev_directo (
  producion text primary key references public.prev_producions(id) on delete cascade,
  estado jsonb not null,
  actualizado timestamptz default now()
);

-- Seguridad (RLS)
alter table public.prev_perfiles  enable row level security;
alter table public.prev_operas    enable row level security;
alter table public.prev_producions enable row level security;
alter table public.prev_membros   enable row level security;
alter table public.prev_directo   enable row level security;
alter table public.prev_convites  enable row level security;  -- sen políticas: só se toca desde as funcións

drop policy if exists prev_perfiles_ver on public.prev_perfiles;
create policy prev_perfiles_ver on public.prev_perfiles for select using (id = auth.uid() or public.prev_es_admin());
drop policy if exists prev_perfiles_editar on public.prev_perfiles;
create policy prev_perfiles_editar on public.prev_perfiles for update using (id = auth.uid()) with check (id = auth.uid());
revoke update on public.prev_perfiles from authenticated, anon;
grant update (nome) on public.prev_perfiles to authenticated;

drop policy if exists prev_operas_ver on public.prev_operas;
create policy prev_operas_ver on public.prev_operas for select to authenticated using (public.prev_es_membro());
drop policy if exists prev_operas_crear on public.prev_operas;
create policy prev_operas_crear on public.prev_operas for insert to authenticated with check (autor = auth.uid() and public.prev_es_membro());
drop policy if exists prev_operas_editar on public.prev_operas;
create policy prev_operas_editar on public.prev_operas for update to authenticated using (autor = auth.uid() or public.prev_es_admin());
drop policy if exists prev_operas_borrar on public.prev_operas;
create policy prev_operas_borrar on public.prev_operas for delete to authenticated using (autor = auth.uid() or public.prev_es_admin());

drop policy if exists prev_prod_ver on public.prev_producions;
create policy prev_prod_ver on public.prev_producions for select to authenticated using (public.prev_puede(id));
drop policy if exists prev_prod_crear on public.prev_producions;
create policy prev_prod_crear on public.prev_producions for insert to authenticated with check (owner = auth.uid() and public.prev_es_membro());
drop policy if exists prev_prod_editar on public.prev_producions;
create policy prev_prod_editar on public.prev_producions for update to authenticated using (public.prev_puede(id));
drop policy if exists prev_prod_borrar on public.prev_producions;
create policy prev_prod_borrar on public.prev_producions for delete to authenticated using (owner = auth.uid() or public.prev_es_admin());

drop policy if exists prev_membros_ver on public.prev_membros;
create policy prev_membros_ver on public.prev_membros for select to authenticated using (public.prev_puede(producion));

-- El estado en directo no es sensible (posición, reloj): cualquiera puede leerlo, solo el equipo escribe.
drop policy if exists prev_directo_ver on public.prev_directo;
create policy prev_directo_ver on public.prev_directo for select using (true);
drop policy if exists prev_directo_crear on public.prev_directo;
create policy prev_directo_crear on public.prev_directo for insert to authenticated with check (public.prev_puede(producion));
drop policy if exists prev_directo_editar on public.prev_directo;
create policy prev_directo_editar on public.prev_directo for update to authenticated using (public.prev_puede(producion));

-- Acceso de la compañía con código (sin cuenta)
create or replace function public.prev_por_codigo(c text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('id', p.id, 'producion', p.datos, 'opera', o.datos)
  from public.prev_producions p join public.prev_operas o on o.id = p.opera
  where p.codigo = upper(trim(c)) limit 1;
$$;
grant execute on function public.prev_por_codigo(text) to anon, authenticated;

-- Invitar a otra cuenta (por su correo) a editar una producción
create or replace function public.prev_invitar(p text, correo text) returns text
language plpgsql security definer set search_path = public as $$
declare u uuid; c text := lower(trim(correo));
begin
  if not (public.prev_es_admin() or exists(select 1 from public.prev_producions where id = p and owner = auth.uid())) then
    return 'sin_permiso'; end if;
  if c !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then return 'correo_mal'; end if;
  select id into u from public.prev_perfiles where lower(email) = c;
  if u is null then
    insert into public.prev_convites(email, producion) values (c, p) on conflict do nothing;
    return 'convidado';
  end if;
  insert into public.prev_membros(producion, usuario) values (p, u) on conflict do nothing;
  return 'ok';
end $$;
grant execute on function public.prev_invitar(text, text) to authenticated;

create or replace function public.prev_equipo(p text) returns table(email text)
language sql stable security definer set search_path = public as $$
  select pf.email from public.prev_membros m join public.prev_perfiles pf on pf.id = m.usuario
  where m.producion = p and public.prev_puede(p);
$$;
grant execute on function public.prev_equipo(text) to authenticated;

-- Tiempo real para el directo y para los cambios de producción
do $$ begin
  begin alter publication supabase_realtime add table public.prev_directo; exception when others then null; end;
  begin alter publication supabase_realtime add table public.prev_producions; exception when others then null; end;
end $$;

-- Entrada en ¡Prevenidas!: crea o perfil só se a conta ten dereito.
-- Vale se: (a) xa ten perfil; (b) a conta creouse desde ¡Prevenidas!
-- (marca app_metadata.apps = ["prevenidas"], que pon o disparador común marcar_app_conta
-- e que o usuario non pode cambiar); (c) o seu correo ten un convite.
create or replace function public.prev_entrar() returns text
language plpgsql security definer set search_path = public as $$
declare uid uuid := auth.uid(); em text; meta jsonb; r text;
begin
  if uid is null then return 'sen_sesion'; end if;
  select rol into r from public.prev_perfiles where id = uid;
  if r is not null then return r; end if;
  select lower(email), raw_app_meta_data into em, meta from auth.users where id = uid;
  if coalesce(meta->'apps','[]'::jsonb) ? 'prevenidas'
     or exists(select 1 from public.prev_convites where lower(email) = em) then
    insert into public.prev_perfiles(id, email) values (uid, em) on conflict do nothing;
    insert into public.prev_membros(producion, usuario)
      select c.producion, uid from public.prev_convites c
      join public.prev_producions p on p.id = c.producion
      where lower(c.email) = em on conflict do nothing;
    delete from public.prev_convites where lower(email) = em;
    return 'regidor';
  end if;
  return 'non_autorizada';
end $$;
revoke execute on function public.prev_entrar() from public, anon;
grant execute on function public.prev_entrar() to authenticated;

-- Convidar a alguén só á app (sen produción): só admin
create or replace function public.prev_convidar_app(correo text) returns text
language plpgsql security definer set search_path = public as $$
begin
  if not public.prev_es_admin() then return 'sin_permiso'; end if;
  insert into public.prev_convites(email) values (lower(trim(correo))) on conflict do nothing;
  return 'convidado';
end $$;
grant execute on function public.prev_convidar_app(text) to authenticated;

-- 6) Hazte administrador (cambia el correo por el tuyo y ejecútalo DESPUÉS de crear tu cuenta en la app)
-- (se a túa conta xa existía noutra app, isto tamén crea o perfil)
-- insert into public.prev_perfiles(id, email, rol)
--   select id, lower(email), 'admin' from auth.users where lower(email) = 'tu-correo@ejemplo.com'
--   on conflict (id) do update set rol = 'admin';
