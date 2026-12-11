-- Segundo anexo: o plano de auditoria em PDF separado. Apagado junto com os demais campos temporários.
alter table public.pedidos add column if not exists plano_b64 text;

create or replace function public.limpar_pedidos() returns void
language sql security definer set search_path = public as $$
  update public.pedidos
     set email = null, nome = null, subject = null, body = null, pdf_b64 = null, plano_b64 = null, token_hash = null,
         status = case when status = 'pendente' then 'expirado' else status end
   where status in ('pendente','expirado','enviado')
     and created_at < now() - interval '24 hours'
     and (body is not null or pdf_b64 is not null or plano_b64 is not null or email is not null);
  update public.pedidos
     set status = 'falhou', email = null, nome = null, subject = null, body = null, pdf_b64 = null, plano_b64 = null
   where status in ('fila','enviando') and created_at < now() - interval '7 days';
  delete from public.pedidos where created_at < now() - interval '90 days';
$$;
revoke all on function public.limpar_pedidos() from public, anon, authenticated;
grant execute on function public.limpar_pedidos() to service_role;
