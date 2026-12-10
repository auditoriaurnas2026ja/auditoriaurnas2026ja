-- Fila de envio: pedidos confirmados saem 1 por minuto, para não sobrecarregar o destino.
create extension if not exists pg_cron;
create extension if not exists pg_net with schema extensions;

alter table public.pedidos drop constraint if exists pedidos_status_check;
alter table public.pedidos add constraint pedidos_status_check
  check (status in ('pendente','fila','enviando','enviado','expirado','falhou'));
alter table public.pedidos add column if not exists tentativas int not null default 0;
create index if not exists pedidos_fila_idx on public.pedidos (status, confirmed_at);

-- Token interno que o agendador usa para chamar a função (não sai do banco).
create table if not exists public.config (chave text primary key, valor text not null);
alter table public.config enable row level security;
revoke all on public.config from public, anon, authenticated;
grant select on public.config to service_role;
insert into public.config (chave, valor)
values ('cron_token', encode(extensions.gen_random_bytes(32), 'hex'))
on conflict (chave) do nothing;

-- Pega o próximo da fila de forma atômica.
create or replace function public.proximo_da_fila() returns setof public.pedidos
language sql security definer set search_path = public as $$
  update public.pedidos set status = 'enviando', tentativas = tentativas + 1
   where id = (select id from public.pedidos
                where status = 'fila' or (status = 'enviando' and confirmed_at < now() - interval '10 minutes' and tentativas < 3)
                order by confirmed_at limit 1 for update skip locked)
  returning *;
$$;

-- Posição de um pedido na fila.
create or replace function public.posicao_na_fila(p_id uuid) returns int
language sql security definer set search_path = public as $$
  select count(*)::int from public.pedidos
   where status in ('fila','enviando')
     and confirmed_at <= (select confirmed_at from public.pedidos where id = p_id);
$$;

-- Limpeza: não apaga o conteúdo de quem está na fila.
create or replace function public.limpar_pedidos() returns void
language sql security definer set search_path = public as $$
  update public.pedidos
     set email = null, nome = null, subject = null, body = null, pdf_b64 = null, token_hash = null,
         status = case when status = 'pendente' then 'expirado' else status end
   where status in ('pendente','expirado','enviado')
     and created_at < now() - interval '24 hours'
     and (body is not null or pdf_b64 is not null or email is not null);
  update public.pedidos
     set status = 'falhou', email = null, nome = null, subject = null, body = null, pdf_b64 = null
   where status in ('fila','enviando') and created_at < now() - interval '7 days';
  delete from public.pedidos where created_at < now() - interval '90 days';
$$;

revoke all on function public.proximo_da_fila() from public, anon, authenticated;
revoke all on function public.posicao_na_fila(uuid) from public, anon, authenticated;
revoke all on function public.limpar_pedidos() from public, anon, authenticated;
grant execute on function public.proximo_da_fila() to service_role;
grant execute on function public.posicao_na_fila(uuid) to service_role;
grant execute on function public.limpar_pedidos() to service_role;

-- Agendador: a cada minuto chama a função com o token interno.
select cron.unschedule('processar-fila') where exists (select 1 from cron.job where jobname = 'processar-fila');
select cron.schedule('processar-fila', '* * * * *', $$
  select net.http_post(
    url := 'https://uvddtclmbvudtdndxwsp.supabase.co/functions/v1/pedido',
    headers := jsonb_build_object('Content-Type', 'application/json'),
    body := jsonb_build_object('acao', 'processar', 'token', (select valor from public.config where chave = 'cron_token'))
  );
$$);
