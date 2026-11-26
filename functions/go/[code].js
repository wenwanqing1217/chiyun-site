// 成品合作跳转：/go/CPxxxxxx
// 作用：记录点击 → 带 UTM/ref 跳到合作方成品站，合作方用回传 API 报成交。
const enc = new TextEncoder();
async function sha256(s) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(String(s)));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}
const clean = (v, max = 500) => String(v == null ? '' : v).trim().slice(0, max);

export async function onRequest(context) {
  const { request, env, params } = context;
  const code = clean(params.code, 32).toUpperCase();
  if (!env.DB) return new Response('DB not bound', { status: 500 });
  if (!code) return new Response('Not found', { status: 404 });
  try {
    const row = await env.DB.prepare(
      `SELECT product_name, product_url, code FROM product_partners WHERE code = ? AND status = 'approved' LIMIT 1`
    ).bind(code).first();
    if (!row) return new Response('Not found', { status: 404 });

    const ip = (request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || '').split(',')[0].trim();
    const ipHash = ip ? (await sha256(ip + '|chiyun-product')) : '';
    await env.DB.prepare(
      `INSERT INTO product_clicks(code, ip_hash, ua, referer) VALUES(?, ?, ?, ?)`
    ).bind(code, ipHash, clean(request.headers.get('user-agent'), 300), clean(request.headers.get('referer'), 500)).run().catch(() => {});

    const target = new URL(row.product_url);
    target.searchParams.set('utm_source', 'chiyun');
    target.searchParams.set('utm_medium', 'product');
    target.searchParams.set('utm_campaign', code);
    target.searchParams.set('ref', code);
    target.searchParams.set('cid', code);
    const headers = new Headers({
      location: target.toString(),
      'cache-control': 'no-store',
      'set-cookie': `cy_prod_ref=${encodeURIComponent(code)}; Path=/; Max-Age=${30 * 86400}; SameSite=Lax; Secure`,
    });
    return new Response(null, { status: 302, headers });
  } catch (e) {
    return new Response('Bad product link', { status: 502 });
  }
}
