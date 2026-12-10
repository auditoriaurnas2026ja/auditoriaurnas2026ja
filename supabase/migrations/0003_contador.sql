-- Contador público de acessos: 1 por navegador/conexão por dia. Não guarda IP (só HMAC, apagado em 2 dias).
create table if not exists public.visitas_dia (
  dia date not null default (now() at time zone 'America/Sao_Paulo')::date,
  ip_hmac text not null,
  primary key (dia, ip_hmac)
);
alter table public.visitas_dia enable row level security;
revoke all on public.visitas_dia from public, anon, authenticated;
grant select, insert, delete on public.visitas_dia to service_role;

create table if not exists public.contador (id int primary key default 1 check (id = 1), total bigint not null default 0);
alter table public.contador enable row level security;
revoke all on public.contador from public, anon, authenticated;
grant select, insert, update on public.contador to service_role;
insert into public.contador (id, total) values (1, 0) on conflict (id) do nothing;

-- Base exibida somada ao total (0 = só acessos reais medidos aqui).
insert into public.config (chave, valor) values ('contador_base', '0') on conflict (chave) do nothing;

create or replace function public.registrar_visita(p_ip_hmac text) returns bigint
language plpgsql security definer set search_path = public as $$
declare novo int; t bigint; b bigint;
begin
  delete from public.visitas_dia where dia < (now() at time zone 'America/Sao_Paulo')::date - 1;
  insert into public.visitas_dia (ip_hmac) values (p_ip_hmac) on conflict do nothing;
  get diagnostics novo = row_count;
  if novo > 0 then update public.contador set total = total + 1 where id = 1; end if;
  select total into t from public.contador where id = 1;
  select coalesce(valor::bigint, 0) into b from public.config where chave = 'contador_base';
  return t + coalesce(b, 0);
end $$;
revoke all on function public.registrar_visita(text) from public, anon, authenticated;
grant execute on function public.registrar_visita(text) to service_role;
