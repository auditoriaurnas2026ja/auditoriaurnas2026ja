-- Pedidos enviados pelo site. Guarda o mínimo; tudo é apagado em até 90 dias.
create table if not exists public.pedidos (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,            -- comprovante do site (AUJ26-...)
  body_hash text not null,              -- SHA-256 do pedido (impressão digital)
  cpf_hmac text not null,               -- HMAC do CPF, nunca o número
  ip_hmac text,                         -- HMAC do IP, só para limite de abuso
  dest text not null,                   -- e-mail de destino
  status text not null default 'pendente' check (status in ('pendente','enviado','expirado','falhou')),
  token_hash text,                      -- SHA-256 do link de confirmação
  -- campos temporários: apagados ao enviar ou em 24 h
  email text,
  nome text,
  subject text,
  body text,
  pdf_b64 text,
  created_at timestamptz not null default now(),
  confirmed_at timestamptz,
  sent_at timestamptz
);
create index if not exists pedidos_cpf_idx on public.pedidos (cpf_hmac, created_at);
create index if not exists pedidos_ip_idx on public.pedidos (ip_hmac, created_at);

-- Nenhum acesso público: só a Edge Function (service role) lê e escreve.
alter table public.pedidos enable row level security;
revoke all on public.pedidos from anon, authenticated;
grant select, insert, update, delete on public.pedidos to service_role;

-- Limpeza: chamada pela função a cada pedido.
create or replace function public.limpar_pedidos() returns void
language sql security definer set search_path = public as $$
  update public.pedidos
     set email = null, nome = null, subject = null, body = null, pdf_b64 = null, token_hash = null,
         status = case when status = 'pendente' then 'expirado' else status end
   where created_at < now() - interval '24 hours' and (body is not null or pdf_b64 is not null or email is not null);
  delete from public.pedidos where created_at < now() - interval '90 days';
$$;
revoke all on function public.limpar_pedidos() from public, anon, authenticated;
grant execute on function public.limpar_pedidos() to service_role;

-- Função criada pelo Supabase (RLS automático): não deve ser chamável pela API pública.
revoke execute on function public.rls_auto_enable() from public, anon, authenticated;
