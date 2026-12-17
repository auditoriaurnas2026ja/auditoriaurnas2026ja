// Edge Function "pedido": recebe o pedido do formulário, pede confirmação por e-mail
// e, depois de confirmado, envia ao destino com o PDF anexado e cópia para a pessoa.
// Variáveis: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY (automáticas), RESEND_API_KEY,
// HMAC_SECRET, FROM_EMAIL, SITE_URL, TURNSTILE_SECRET (opcional), ALLOWED_ORIGIN.
import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const env = (k: string, d = "") => Deno.env.get(k) ?? d;
const SITE = env("SITE_URL", "https://auditoriaurnas2026ja.com.br");
const FROM = env("FROM_EMAIL", "Cidadão Audita <cidadaoaudita@auditoriaurnas2026ja.com.br>");
const ORIGIN = env("ALLOWED_ORIGIN", SITE);
const db = createClient(env("SUPABASE_URL"), env("SUPABASE_SERVICE_ROLE_KEY"), { auth: { persistSession: false } });

const LIMITE_CPF_DIA = 5;
const LIMITE_IP_DIA = 10;
const MAX_PDF = 3_000_000; // base64
// Destinos aceitos para envio automático: Justiça Eleitoral, MP, Defensoria, OAB e entidades .org.br.
// E-mails oficiais da lista de entidades do site (verificados em 11/12/2026).
const DEST_LISTA = new Set(["comitecentral@pcdob.org.br", "contato@psd.org.br", "contato@uniaobrasil.org.br", "contatounidadepopular@gmail.com", "democrata@democrata.org.br", "diretorionacional@mdb.org.br", "falecom@missao.org.br", "juridico22pl@gmail.com", "juridico@podemos.org.br", "juridico@psdb.org.br", "legal.diretorios@novo.org.br", "nacional.pv@gmail.com", "nacional@avante70.org.br", "pcb@pcb.org.br", "pge-atendimento@mpf.mp.br", "pmn33@pmn.org.br", "portavozes@redesustentabilidade.org.br", "pp@pp.org.br", "prdnacional25.contato@gmail.com", "presidencia@cidadania23.org.br", "presidencia@psol50.org.br", "presidencia@pt.org.br", "protocolocfoab@oab.org.br", "psb@psbnacional.org.br", "pstunacional@gmail.com", "ptcnacionaldf@gmail.com", "sbc@sbc.org.br", "secretarianacional@pdt.org.br", "secretarianacional@republicanos10.org.br", "sorg@sorg.pco.org.br"]);
// Cópia para as unidades de auditoria e o gabinete do vice-presidente quando o destino é o Protocolo do TSE
// (fonte: tse.jus.br/institucional/contatos-organograma, conferida em 17/12/2026).
const CC_TSE = ["auditoria@tse.jus.br", "coaud@tse.jus.br", "seaut@tse.jus.br", "audiencia.gab.alm@tse.jus.br"];
const DEST_OK = [/@tse\.jus\.br$/i, /@tre-[a-z]{2}\.jus\.br$/i, /\.jus\.br$/i, /\.mp\.br$/i, /@mpf\.mp\.br$/i, /defensoria/i, /\.def\.br$/i, /oab/i, /\.org\.br$/i];

const cors = (origin: string | null) => ({
  "Access-Control-Allow-Origin": origin && (origin === ORIGIN || origin.endsWith(".claudeusercontent.com")) ? origin : ORIGIN,
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "content-type, authorization, apikey, x-client-info",
  "Vary": "Origin",
});
const json = (o: unknown, status: number, h: Record<string, string>) =>
  new Response(JSON.stringify(o), { status, headers: { ...h, "Content-Type": "application/json" } });

const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const hmac = async (s: string) => {
  const k = await crypto.subtle.importKey("raw", enc.encode(env("HMAC_SECRET")), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(s)));
};

export function cpfValido(c: string): boolean {
  const d = c.replace(/\D/g, "");
  if (d.length !== 11 || /^(\d)\1{10}$/.test(d)) return false;
  for (const n of [9, 10]) {
    let s = 0;
    for (let i = 0; i < n; i++) s += +d[i] * (n + 1 - i);
    const dv = ((s * 10) % 11) % 10;
    if (dv !== +d[n]) return false;
  }
  return true;
}
const escH = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
const htmlDe = (txt: string, link = "") => `<div style="font-family:Arial,sans-serif;font-size:15px;line-height:1.5;color:#1a1a1a;max-width:600px">` +
  escH(txt).split("\n").join("<br>").replace(escH(link || "\u0000"), link ? `<a href="${escH(link)}" style="display:inline-block;background:#00843d;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:bold">Confirmar o envio</a><br><small style="color:#555">${escH(link)}</small>` : "") +
  `<hr style="border:0;border-top:1px solid #ddd;margin:20px 0"><small style="color:#666">Auditoria Urnas 2026 Já · site independente, sem vínculo com o TSE · auditoriaurnas2026ja.com.br</small></div>`;
const emailOk = (e: string) => /^[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+$/.test(e) && e.length < 200;

async function resend(payload: Record<string, unknown>, link = "") {
  if (payload.text && !payload.html) payload.html = htmlDe(String(payload.text), link);
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${env("RESEND_API_KEY")}`, "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!r.ok) throw new Error("envio falhou: " + r.status + " " + (await r.text()).slice(0, 200));
}

async function captchaOk(token: string, ip: string) {
  const secret = env("TURNSTILE_SECRET");
  if (!secret) return true; // captcha desligado até ser configurado
  const f = new FormData();
  f.append("secret", secret); f.append("response", token || ""); if (ip) f.append("remoteip", ip);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: f });
  return (await r.json()).success === true;
}

async function solicitar(b: any, ip: string) {
  await db.rpc("limpar_pedidos");
  const nome = String(b.nome || "").trim().slice(0, 120);
  const email = String(b.email || "").trim().toLowerCase();
  const dest = String(b.dest || "").trim().toLowerCase();
  const cpf = String(b.cpf || "").replace(/\D/g, "");
  const subject = String(b.subject || "").slice(0, 200);
  const body = String(b.text || "").slice(0, 20000);
  const code = String(b.code || "");
  const pdf = String(b.pdf_b64 || "");
  if (!nome || !emailOk(email)) return [400, { erro: "Informe nome e e-mail válidos." }];
  if (cpf && !cpfValido(cpf)) return [400, { erro: "CPF inválido. Corrija ou deixe o campo em branco." }];
  if (!emailOk(dest) || !(dest === email || DEST_LISTA.has(dest) || DEST_OK.some((r) => r.test(dest)))) return [400, { erro: "Este destino não aceita envio automático. Use o envio pelo seu próprio e-mail." }];
  if (!/^AUJ26-\d{8}-[0-9A-F]{8}$/.test(code) || !subject.includes(code)) return [400, { erro: "Comprovante inválido. Gere o pedido novamente." }];
  if (!pdf || pdf.length > MAX_PDF || !/^[A-Za-z0-9+/=]+$/.test(pdf)) return [400, { erro: "PDF ausente ou grande demais." }];
  if (!(await captchaOk(String(b.captcha || ""), ip))) return [400, { erro: "Confirme que você não é um robô." }];

  const cpf_hmac = cpf ? await hmac("cpf:" + cpf) : await hmac("email:" + email); // limite por CPF ou, sem CPF, por e-mail
  const ip_hmac = ip ? await hmac("ip:" + ip) : null;
  const desde = new Date(Date.now() - 864e5).toISOString();
  // um pedido ainda não confirmado é substituído pelo novo; só os confirmados contam no limite
  await db.from("pedidos").update({ status: "expirado", email: null, nome: null, subject: null, body: null, pdf_b64: null, token_hash: null })
    .eq("cpf_hmac", cpf_hmac).eq("status", "pendente");
  const { count: nCpf } = await db.from("pedidos").select("id", { count: "exact", head: true })
    .eq("cpf_hmac", cpf_hmac).in("status", ["fila", "enviando", "enviado"]).gte("created_at", desde);
  if ((nCpf ?? 0) >= LIMITE_CPF_DIA) return [429, { erro: cpf ? "Este CPF já enviou 5 pedidos nas últimas 24 horas. Tente amanhã." : "Este e-mail já enviou 5 pedidos nas últimas 24 horas. Tente amanhã." }];
  if (ip_hmac) {
    const { count: nIp } = await db.from("pedidos").select("id", { count: "exact", head: true }).eq("ip_hmac", ip_hmac).gte("created_at", desde);
    if ((nIp ?? 0) >= LIMITE_IP_DIA) return [429, { erro: "Muitos pedidos desta conexão hoje. Tente amanhã." }];
  }

  const token = hex(crypto.getRandomValues(new Uint8Array(32)).buffer);
  const body_hash = await sha256(body);
  const { data, error } = await db.from("pedidos").insert({
    code, body_hash, cpf_hmac, ip_hmac, dest, token_hash: await sha256(token), email, nome, subject, body, pdf_b64: pdf,
  }).select("id").single();
  if (error) return [409, { erro: "Este comprovante já foi usado. Gere o pedido novamente." }];

  const link = `${SITE}/confirmar.html?id=${data.id}&t=${token}`;
  await resend({
    from: FROM, to: [email], subject: `Confirme o envio do seu pedido ${code}`,
    text: `Olá, ${nome}.\n\nRecebemos no site Auditoria Urnas 2026 Já um pedido em seu nome, com o comprovante ${code}, para envio a ${dest}.\n\nPara confirmar e enviar, abra este link em até 24 horas:\n${link}\n\nSe não foi você, ignore este e-mail: nada será enviado.\n\nO código ${code} é um comprovante do site, que é independente e não tem vínculo com o TSE. O número oficial é dado por quem recebe o pedido.`,
  }, link);
  return [200, { ok: true, id: data.id, msg: `Enviamos um link de confirmação para ${email}. O pedido só sai depois que você confirmar.` }];
}

async function confirmar(b: any) {
  const id = String(b.id || ""), t = String(b.t || "");
  if (!/^[0-9a-f-]{36}$/.test(id) || !/^[0-9a-f]{64}$/.test(t)) return [400, { erro: "Link inválido." }];
  const { data: p } = await db.from("pedidos").select("*").eq("id", id).single();
  if (!p) return [404, { erro: "Pedido não encontrado ou já apagado." }];
  if (["fila", "enviando", "enviado"].includes(p.status)) return [200, { ok: true, code: p.code, dest: p.dest, msg: p.status === "enviado" ? "Este pedido já foi enviado." : "Este pedido já está na fila de envio." }];
  if (p.status !== "pendente" || Date.now() - Date.parse(p.created_at) > 864e5) return [410, { erro: "Link expirado. Gere o pedido novamente." }];
  if ((await sha256(t)) !== p.token_hash) return [403, { erro: "Link inválido." }];
  // entra na fila; o envio sai 1 por minuto (acao "processar")
  const { data: lock } = await db.from("pedidos").update({ status: "fila", confirmed_at: new Date().toISOString(), token_hash: null })
    .eq("id", id).eq("status", "pendente").select("id");
  if (!lock?.length) return [200, { ok: true, code: p.code, dest: p.dest, msg: "Este pedido já foi confirmado." }];
  const { data: pos } = await db.rpc("posicao_na_fila", { p_id: id });
  const n = Number(pos) || 1;
  return [200, { ok: true, code: p.code, dest: p.dest, posicao: n,
    msg: `Confirmado! O pedido ${p.code} entrou na fila de envio para ${p.dest}, na posição ${n}. A previsão é de cerca de ${n} minuto${n > 1 ? "s" : ""}. Você recebe a cópia no seu e-mail quando ele sair.` }];
}

async function processar(b: any) {
  const { data: cfg } = await db.from("config").select("valor").eq("chave", "cron_token").single();
  if (!cfg || String(b.token || "") !== cfg.valor) return [403, { erro: "Proibido." }];
  await db.rpc("limpar_pedidos");
  const { data: rows } = await db.rpc("proximo_da_fila");
  const p = rows?.[0];
  if (!p) return [200, { ok: true, fila: 0 }];
  try {
    await resend({
      from: FROM, to: [p.dest], cc: p.dest === "protocolo@tse.jus.br" ? [p.email, ...CC_TSE] : [p.email], reply_to: p.email, subject: p.subject,
      text: p.body + `\n\n---\nEnviado por ${p.nome} (${p.email}) por meio do site independente Auditoria Urnas 2026 Já, após confirmação do próprio e-mail. Responda diretamente a ${p.email}.`,
      attachments: [{ filename: `${p.code}.pdf`, content: p.pdf_b64 }],
    });
  } catch (e) {
    console.error(e);
    if (p.tentativas < 3) {
      await db.from("pedidos").update({ status: "fila" }).eq("id", p.id);
    } else {
      await db.from("pedidos").update({ status: "falhou", email: null, nome: null, subject: null, body: null, pdf_b64: null }).eq("id", p.id);
      try {
        await resend({ from: FROM, to: [p.email], subject: `Não foi possível enviar o pedido ${p.code}`,
          text: `Olá, ${p.nome}.\n\nTentamos 3 vezes e não conseguimos enviar o seu pedido ${p.code} para ${p.dest}. Gere o pedido de novo no site e use a opção de envio pelo seu próprio e-mail.\n\nAuditoria Urnas 2026 Já (site independente, sem vínculo com o TSE).` });
      } catch (_) { /* sem mais tentativas */ }
    }
    return [200, { ok: false }];
  }
  await db.from("pedidos").update({ status: "enviado", sent_at: new Date().toISOString(), email: null, nome: null, subject: null, body: null, pdf_b64: null }).eq("id", p.id);
  return [200, { ok: true, enviado: p.code }];
}

async function status(b: any) {
  const id = String(b.id || "");
  if (!/^[0-9a-f-]{36}$/.test(id)) return [400, { erro: "Pedido inválido." }];
  const { data: p } = await db.from("pedidos").select("code,dest,status,confirmed_at,sent_at").eq("id", id).single();
  if (!p) return [404, { erro: "Pedido não encontrado." }];
  return [200, { ok: true, ...p }];
}

async function visita(ip: string) {
  const { data } = await db.rpc("registrar_visita", { p_ip_hmac: await hmac("visita:" + (ip || crypto.randomUUID())) });
  return [200, { total: Number(data) || 0 }];
}

Deno.serve(async (req) => {
  const h = cors(req.headers.get("origin"));
  if (req.method === "OPTIONS") return new Response(null, { headers: h });
  if (req.method !== "POST") return json({ erro: "Método não permitido." }, 405, h);
  const ip = (req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for") || "").split(",")[0].trim();
  try {
    const b = await req.json();
    const [s, o] = b.acao === "visita" ? await visita(ip) : b.acao === "status" ? await status(b) : b.acao === "confirmar" ? await confirmar(b) : b.acao === "processar" ? await processar(b) : await solicitar(b, ip);
    return json(o, s as number, h);
  } catch (e) {
    console.error(e);
    return json({ erro: "Erro interno. Tente de novo ou use o envio pelo seu e-mail." }, 500, h);
  }
});
