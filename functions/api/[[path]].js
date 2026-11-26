// 炽云AI 内部工作台 · Pages Functions API
// 路由前缀 /api/*，数据存储 Cloudflare D1（binding: DB）
import { SEED } from '../seed.js';

const COOKIE_NAME = 'cy_sid';
const SESSION_DAYS = 30;
const MAX_IMG = 900 * 1024;

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
const fail = (msg, status = 400) => json({ ok: false, error: msg }, status);
const ok = (data = {}) => json({ ok: true, ...data });

const enc = new TextEncoder();
const toHex = (buf) => Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (h) => {
  const a = new Uint8Array(h.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16);
  return a;
};
const randHex = (n) => toHex(crypto.getRandomValues(new Uint8Array(n)));

async function sha256Hex(s) {
  return toHex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(s))));
}

async function hashPassword(pw, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: fromHex(saltHex), iterations: 30000 },
    key,
    256
  );
  return toHex(new Uint8Array(bits));
}

function readCookie(req, name) {
  const c = req.headers.get('cookie') || '';
  for (const part of c.split(';')) {
    const i = part.indexOf('=');
    if (i > -1 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}

function sessionCookie(token, maxAge = SESSION_DAYS * 86400) {
  return `${COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

const clean = (v, max = 5000) => String(v == null ? '' : v).trim().slice(0, max);
const boolInt = (v) => (v ? 1 : 0);
const csvCell = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';

async function currentUser(env, req) {
  const token = readCookie(req, COOKIE_NAME);
  if (!token) return null;
  const row = await env.DB.prepare(
    `SELECT u.id, u.username, u.name, u.role, u.title, u.phone, u.wechat, u.created_at,
            u.role_type, u.parent_id, u.channel_code, u.commission_rate, u.team_no,
            u.partner_type, u.certified_lines, u.agreement_at, u.agreement_version, u.agreement_hash, u.agreement_pdf_url, s.expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token = ? AND s.expires_at > datetime('now') AND u.status = 'active'`
  )
    .bind(token)
    .first();
  return row || null;
}

function isAdmin(u) {
  return u && u.role === 'admin';
}
function canEdit(u, ownerId) {
  return isAdmin(u) || Number(u.id) === Number(ownerId);
}
// 客户负责人 / 来源合伙人 / 管理员都能维护；归属变更只走管理员转移接口
function canManageCustomer(u, row) {
  return isAdmin(u) || Number(u.id) === Number(row.owner_id) || Number(u.id) === Number(row.source_agent_id);
}
async function checkAdminPassword(env, user, password) {
  const pw = String(password || '');
  if (!pw) return false;
  const row = await env.DB.prepare(`SELECT pass_hash, pass_salt FROM users WHERE id = ?`).bind(user.id).first();
  if (!row) return false;
  return (await hashPassword(pw, row.pass_salt)) === row.pass_hash;
}
async function audit(env, user, action, detail, request) {
  try {
    const ip = (request && (request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || '')).split(',')[0].trim();
    await env.DB.prepare(
      `INSERT INTO audit_logs(actor_id, actor_name, action, detail, ip) VALUES(?, ?, ?, ?, ?)`
    ).bind(Number(user.id) || 0, clean(user.name, 64), clean(action, 64), clean(detail, 2000), clean(ip, 64)).run();
  } catch (e) { /* 审计失败不阻断业务 */ }
}

async function createSession(env, userId) {
  const token = randHex(24);
  await env.DB.prepare(
    `INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, datetime('now', '+${SESSION_DAYS} days'))`
  )
    .bind(token, userId)
    .run();
  await env.DB.prepare(`UPDATE users SET last_login = datetime('now') WHERE id = ?`).bind(userId).run();
  return token;
}

async function masterLogin(env, role) {
  const username = role === 'admin' ? 'zx123' : 'staff';
  let user = await env.DB.prepare(`SELECT * FROM users WHERE username = ?`).bind(username).first();
  if (!user) {
    const salt = randHex(16);
    const pass = await hashPassword(randHex(16), salt);
    const res = await env.DB.prepare(
      `INSERT INTO users (username, name, role, pass_hash, pass_salt, title)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(username, role === 'admin' ? '管理账号' : '公共体验账号', role, pass, salt, role === 'admin' ? '老板 / 管理层' : '公共账号')
      .run();
    user = await env.DB.prepare(`SELECT * FROM users WHERE id = ?`).bind(res.meta.last_row_id).first();
  }
  const token = await createSession(env, user.id);
  return { user, token };
}

const PWD_CHARS = 'abcdefghjkmnpqrstuvwxyz23456789';
function genPassword(len = 8) {
  const a = crypto.getRandomValues(new Uint8Array(len));
  return Array.from(a).map((n) => PWD_CHARS[n % PWD_CHARS.length]).join('');
}

async function genUsername(env) {
  const { results } = await env.DB.prepare(`SELECT username FROM users`).all();
  let max = 0;
  for (const r of results) {
    const m = /^cy(\d+)$/.exec(r.username);
    if (m) max = Math.max(max, Number(m[1]));
  }
  let n = max + 1;
  for (;;) {
    const candidate = 'cy' + String(n).padStart(3, '0');
    const dup = await env.DB.prepare(`SELECT id FROM users WHERE username = ?`).bind(candidate).first();
    if (!dup) return candidate;
    n++;
  }
}

// 团队编号：合伙人 001/002…，成员 001-01/001-02…（前缀即团号，隔级裂变仍能识别归属）
async function genTeamNo(env, parentId) {
  const pid = Number(parentId || 0);
  if (!pid) {
    const { results } = await env.DB.prepare(
      `SELECT team_no FROM users WHERE team_no GLOB '[0-9][0-9][0-9]'`
    ).all();
    let max = 0;
    for (const r of results) max = Math.max(max, Number(r.team_no) || 0);
    return String(max + 1).padStart(3, '0');
  }
  const p = await env.DB.prepare(`SELECT team_no FROM users WHERE id = ?`).bind(pid).first();
  let root = (p && /^\d{3}/.test(p.team_no || '')) ? p.team_no.slice(0, 3) : '';
  if (!root) {
    root = await genTeamNo(env, 0);
    await env.DB.prepare(`UPDATE users SET team_no = ? WHERE id = ? AND (team_no IS NULL OR team_no = '')`).bind(root, pid).run();
  }
  const { results: sibs } = await env.DB.prepare(
    `SELECT team_no FROM users WHERE team_no LIKE ?`
  ).bind(root + '-%').all();
  let max = 0;
  for (const r of sibs) {
    const m = /-(\d+)$/.exec(r.team_no || '');
    if (m) max = Math.max(max, Number(m[1]) || 0);
  }
  return root + '-' + String(max + 1).padStart(2, '0');
}

// 老库回填：按 id 升序给无编号的推广员/合伙人补号（幂等，只处理空号）
async function backfillTeamNos(env) {
  const { results } = await env.DB.prepare(
    `SELECT id, parent_id, role_type, role FROM users
       WHERE (team_no IS NULL OR team_no = '') AND status = 'active' ORDER BY id ASC`
  ).all();
  for (const u of results) {
    if (u.role === 'admin') continue;
    if (!['agent', 'leader'].includes(u.role_type || '')) continue;
    const no = await genTeamNo(env, u.parent_id);
    await env.DB.prepare(
      `UPDATE users SET team_no = ? WHERE id = ? AND (team_no IS NULL OR team_no = '')`
    ).bind(no, u.id).run();
  }
}

async function createMember(env, body) {
  const name = clean(body.name, 32);
  if (!name) return fail('请填写姓名');
  const username = await genUsername(env);
  const password = genPassword(8);
  const salt = randHex(16);
  const hash = await hashPassword(password, salt);
  await env.DB.prepare(
    `INSERT INTO users (username, name, role, pass_hash, pass_salt, title, phone, team_no)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(username, name, body.role === 'admin' ? 'admin' : 'staff', hash, salt, clean(body.title, 32), clean(body.phone, 32), '')
    .run();
  return ok({ username, password });
}

async function handleRegister(env, body) {
  const code = clean(body.code, 64).toUpperCase();
  const name = clean(body.name, 32);
  const password = String(body.password || '');
  if (!code) return fail('请填写邀请码');
  if (!name) return fail('请填写姓名');
  if (password.length < 6) return fail('密码至少 6 位');
  if (body.agreed !== true) return fail('请先阅读并同意《线上合伙人规则》与《线上合伙人合作协议》');
  const phone = clean(body.phone, 32);
  // 防伪装：手机号必填且唯一。客户的手机号若已注册为推广员，报备环节会被拦截；推广员没手机号则无法溯源
  if (!phone) return fail('请填写本人手机号（佣金归属与防套佣都靠它）');
  if (!/^1\d{10}$/.test(phone)) return fail('手机号格式不对（11位数字）');
  const inv = await env.DB.prepare(`SELECT * FROM invites WHERE code = ? AND active = 1`).bind(code).first();
  if (!inv) return fail('邀请码无效或已停用');
  const phoneDup = await env.DB.prepare(`SELECT id FROM users WHERE phone = ? LIMIT 1`).bind(phone).first();
  if (phoneDup) return fail('该手机号已注册过，请直接登录或联系管理员');
  const username = await genUsername(env);
  const salt = randHex(16);
  const hash = await hashPassword(password, salt);
  // 子码裂变：用成员子码注册 → 自动挂到该成员名下（parent_id），渠道号=子码，角色=推广员
  const ownerId = Number(inv.owner_id) || 0;
  const teamNo = await genTeamNo(env, ownerId);
  const partnerType = inv.role === 'admin' ? 'staff'
    : (['traffic', 'industry', 'resource', 'developer'].includes(inv.partner_type) ? inv.partner_type : 'traffic');
  const agreementVersion = 'v9-2026-11-25';
  const agreementHash = await sha256Hex([username, name, phone, agreementVersion, Date.now()].join('|'));
  const res = await env.DB.prepare(
    `INSERT INTO users (username, name, role, pass_hash, pass_salt, phone, role_type, parent_id, channel_code, commission_rate, team_no, partner_type, agreement_at, agreement_version, agreement_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), ?, ?)`
  )
    .bind(username, name, inv.role === 'admin' ? 'admin' : 'staff', hash, salt, phone,
      inv.role === 'admin' ? null : 'agent', ownerId, ownerId ? code : '', ownerId ? 0.05 : 0.4, teamNo, partnerType,
      agreementVersion, agreementHash)
    .run();
  await env.DB.prepare(`UPDATE invites SET used_count = used_count + 1 WHERE code = ?`).bind(code).run();
  // 裂变即时反馈：新势力用子码注册成功 → 立刻通知合伙人（正反馈越快，带人越起劲）
  if (ownerId) {
    await notify(env, ownerId, 'invite', '你的新势力上线了：' + name,
      name + ' 已用你的邀请码 ' + code + ' 加入团队。记得主动带TA跑通第一单——TA 出首单（客户实付≥500）公司另发你 TA 首单佣金的 25%，单笔最高 100 元，一次性，不从 TA 佣金里扣。', '/console?tab=members');
  }
  const token = await createSession(env, res.meta.last_row_id);
  const user = await env.DB.prepare(`SELECT * FROM users WHERE id = ?`).bind(res.meta.last_row_id).first();
  return new Response(JSON.stringify({ ok: true, user: publicUser(user), username }), {
    status: 200,
    headers: { 'content-type': 'application/json; charset=utf-8', 'set-cookie': sessionCookie(token), 'cache-control': 'no-store' },
  });
}

// 合伙人申请：公开表单 → 直接发一个归属明确的邀请码
// 规则：带别人的邀请码来申请 → 归那个人的团队；裸申请 → 默认归站点主账号（我的团队）。
async function handleApply(env, body) {
  const name = clean(body.name, 32);
  const phone = clean(body.phone, 32);
  const wechat = clean(body.wechat, 64);
  const note = clean(body.note, 300);
  const ref = clean(body.ref, 64).toUpperCase();
  const partnerTypeRaw = clean(body.partner_type, 16);
  const partnerType = ['traffic', 'industry', 'resource', 'developer'].includes(partnerTypeRaw) ? partnerTypeRaw : 'traffic';
  if (body.agreed !== true) return fail('请先阅读并同意《线上合伙人规则》与《线上合伙人合作协议》');
  if (!name) return fail('请填写称呼');
  if (!/^1\d{10}$/.test(phone)) return fail('请填写正确的 11 位手机号');
  const dup = await env.DB.prepare(`SELECT id FROM users WHERE phone = ? LIMIT 1`).bind(phone).first();
  if (dup) return fail('该手机号已注册过，请直接登录工作台');

  // 7 天内重复提交：直接返回上次生成的码，避免刷码
  const recent = await env.DB.prepare(
    `SELECT code FROM applications WHERE phone = ? AND created_at > datetime('now', '-7 days') ORDER BY id DESC LIMIT 1`
  ).bind(phone).first();
  if (recent && recent.code) {
    const inv = await env.DB.prepare(`SELECT code, owner_id FROM invites WHERE code = ? AND active = 1`).bind(recent.code).first();
    if (inv) return ok({ code: inv.code, reused: true, owner_name: await ownerName(env, Number(inv.owner_id) || 0) });
  }

  let ownerId = 0;
  if (ref) {
    const inv = await env.DB.prepare(`SELECT * FROM invites WHERE code = ? AND active = 1`).bind(ref).first();
    if (!inv) return fail('推荐码无效，请检查后重试，或留空由公司分配');
    ownerId = Number(inv.owner_id) || 0;
  }
  if (!ownerId) {
    // 裸申请归属：优先用设置里的站点主账号（settings.default_owner_id，可在 /api/settings 改），
    // 其次取"最近登录的管理员"，最后才回退 id 最小的管理员。
    // 原逻辑直接取 id 最小 → 会落到早期的管理账号 zx123 名下，新人挂错团队、业绩算给别人。
    ownerId = Number(await getSetting(env, 'default_owner_id')) || 0;
    if (!ownerId) {
      const boss = await env.DB.prepare(
        `SELECT id FROM users WHERE role = 'admin' AND status = 'active'
          ORDER BY COALESCE(NULLIF(last_login,''),'') DESC, id ASC LIMIT 1`
      ).first();
      ownerId = boss ? Number(boss.id) : 0;
    }
  }
  // 生成归属码：有主 → 用主账号渠道前缀；无主 → 公司总码
  let code = '';
  if (ownerId) {
    const owner = await env.DB.prepare(`SELECT channel_code FROM users WHERE id = ?`).bind(ownerId).first();
    const prefix = ((owner && owner.channel_code) || 'CY' + String(ownerId).padStart(3, '0')).toUpperCase();
    for (let i = 0; i < 6; i++) {
      const cand = prefix + '-' + randHex(2).toUpperCase();
      const ex = await env.DB.prepare(`SELECT code FROM invites WHERE code = ?`).bind(cand).first();
      if (!ex) { code = cand; break; }
    }
    if (!code) code = prefix + '-' + randHex(3).toUpperCase();
  } else {
    code = 'CY' + randHex(2).toUpperCase() + randHex(2).toUpperCase();
  }
  await env.DB.prepare(`INSERT INTO invites (code, note, owner_id, partner_type) VALUES (?, ?, ?, ?)`)
    .bind(code, clean('申请加入·' + name + (wechat ? ' / ' + wechat : ''), 64), ownerId, partnerType).run();
  await env.DB.prepare(
    `INSERT INTO applications (name, phone, wechat, note, ref_code, code, owner_id, partner_type, agreed_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))`
  ).bind(name, phone, wechat, note, ref, code, ownerId, partnerType).run();
  const ownerLabel = await ownerName(env, ownerId);
  if (ownerId) {
    await notify(env, ownerId, 'apply', '新的合伙人申请：' + name,
      name + '（' + phone.slice(0, 3) + '****' + phone.slice(-4) + '）从招募页申请加入，已自动生成归属你的邀请码 ' + code + '。', '/console?tab=invites');
  }
  return ok({ code, owner_name: ownerLabel });
}

// 客户登记：客户只填手机号（可选称呼/微信/想买什么），锁 98 折；订单号由合伙人/公司登记
async function handleCustomerRegister(env, body, request) {
  const phone = clean(body.phone, 32);
  const name = clean(body.name, 32) || '客户自助登记';
  const wechat = clean(body.wechat, 64);
  const ref = clean(body.ref, 64).toUpperCase();
  const bizRaw = clean(body.biz_line, 32) || '算力';
  const bizLine = ['算力', '海外模型', '海外模型走量', '裸金属', '训力券', '服务器售卖', '建站服务', 'OPC招商', '公寓出租'].includes(bizRaw) ? bizRaw : '算力';
  if (!/^1\d{10}$/.test(phone)) return fail('请填写正确的 11 位手机号');
  if (body.agreed !== true) return fail('请先阅读并同意《隐私政策》');

  // 同一 IP 每小时最多 20 次，防刷
  const ip = (request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || 'unknown').split(',')[0].trim();
  const key = 'reg:' + ip;
  const guard = await env.DB.prepare(`SELECT n, first FROM login_guard WHERE k = ? AND first > datetime('now', '-1 hour')`).bind(key).first();
  if (guard && Number(guard.n) >= 20) return fail('提交有点频繁，请稍后再试', 429);
  if (guard) await env.DB.prepare(`UPDATE login_guard SET n = n + 1 WHERE k = ?`).bind(key).run();
  else await env.DB.prepare(`INSERT INTO login_guard(k, n, first) VALUES(?, 1, datetime('now')) ON CONFLICT(k) DO UPDATE SET n = 1, first = datetime('now')`).bind(key).run();

  // 归属：推荐码 → 合伙人；没有码 → 公司直属
  let ownerId = 0;
  if (ref) {
    const inv = await env.DB.prepare(`SELECT owner_id FROM invites WHERE code = ? AND active = 1`).bind(ref).first();
    if (inv) ownerId = Number(inv.owner_id) || 0;
    if (!ownerId) {
      const u = await env.DB.prepare(`SELECT id FROM users WHERE channel_code = ? LIMIT 1`).bind(ref).first();
      if (u) ownerId = Number(u.id) || 0;
    }
  }
  const adminId = await firstAdminId(env);
  const ownerStaffId = ownerId || adminId; // 公司直属时 owner_id 记管理员，source_agent_id 必须为 0，避免把公司单算成个人业绩

  const today = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
  const protectedUntil = new Date(Date.now() + 8 * 3600 * 1000 + 30 * 86400 * 1000).toISOString().slice(0, 10);
  const existing = await env.DB.prepare(`SELECT * FROM customers WHERE phone = ? ORDER BY id DESC LIMIT 1`).bind(phone).first();

  if (existing) {
    // 一个手机号只有一份客户档案。保护期内换码/换人登记，一律不改归属，只通知管理员。
    if (Number(existing.source_agent_id || 0) !== ownerId) {
      await notifyAdmins(env, 0, 'customer', '客户重复登记（归属冲突）',
        (existing.name || '') + ' · ' + phone + ' · 原归属 #' + existing.source_agent_id + ' · 新码 ' + (ref || '无') + ' · 已按首次登记保留',
        '/console?tab=customers');
      await logEvent(env, 'attribution_conflict', 0, 'customer', existing.id, 0, 'provisional', '',
        '重复登记未改归属 · 新码 ' + (ref || '无') + ' · 原归属 #' + existing.source_agent_id);
      return ok({ message: '已登记，客户归属以首次登记为准，顾问会联系你', customer_id: existing.id, existing: true });
    }
    // 同归属 / 公司直属：只更新业务线与联系备注，不新建第二条客户档案
    const note = (existing.note || '') + (existing.note ? ' · ' : '') + '客户再次登记' + (wechat ? ' / ' + wechat : '');
    if (Number(existing.source_agent_id || 0) === 0 && ownerId) {
      // 之前是公司直属、现在带有效推荐码：由管理员在后台确认后转移；这里不自动抢客
      await notifyAdmins(env, 0, 'customer', '公司客户带码登记', (existing.name || '') + ' · ' + phone + ' · 新码 ' + ref + ' · 待管理员确认归属', '/console?tab=customers');
    }
    await env.DB.prepare(
      `UPDATE customers SET biz_line = ?, note = ?, consent_at = COALESCE(NULLIF(consent_at, ''), datetime('now')),
         updated_at = datetime('now') WHERE id = ?`
    ).bind(bizLine, note, existing.id).run();
    await logEvent(env, 'lead_created', 0, 'customer', existing.id, 0, 'provisional', '', '客户再次登记 · ' + bizLine);
    return ok({ message: '已登记，顾问会联系你', customer_id: existing.id, existing: true });
  }

  const r = await env.DB.prepare(
    `INSERT INTO customers (owner_id, name, phone, wechat, stage, amount, note, source_agent_id, report_date, channel_code, biz_line, protected_until, consent_at, phone_verified)
     VALUES (?, ?, ?, ?, '线索', '', ?, ?, ?, ?, ?, ?, datetime('now'), 0)`
  ).bind(ownerStaffId, name, phone, wechat, '客户自助登记' + (wechat ? ' / ' + wechat : ''), ownerId, today, ref, bizLine, protectedUntil).run();
  const cid = r.meta.last_row_id;
  await logEvent(env, 'lead_created', 0, 'customer', cid, 0, 'provisional', '', '客户自助登记 · ' + bizLine);
  if (ownerId) {
    await notify(env, ownerId, 'customer', '客户自助登记：' + name,
      phone + ' · ' + bizLine + ' · 记得 7 天内跟进首单', '/console?tab=customers');
  }
  await notifyAdmins(env, ownerId, 'customer', '新客户自助登记：' + name,
    phone + ' · ' + bizLine + ' · 归属 ' + (ownerId ? '#' + ownerId : '公司'), '/console?tab=customers');
  return ok({ message: '登记成功，已锁定 98 折资格', customer_id: cid, redirect_url: 'https://suanli.cn' });
}

// 客户自助绑定订单：不需要登录，手机号 + 共绩订单号 + 金额；先记“待核”，不直接算佣金
async function handleOrderBind(env, body, request) {
  const phone = clean(body.phone, 32);
  const orderId = clean(body.order_id, 64);
  const amount = Number(String(body.amount || '').replace(/[^0-9.]/g, '')) || 0;
  const proof = clean(body.proof, 500);
  const note = clean(body.note, 200);
  const bizRaw = clean(body.biz_line, 32) || '算力';
  const bizLine = ['算力', '海外模型', '海外模型走量', '裸金属', '训力券', '服务器售卖', '建站服务', 'OPC招商', '公寓出租'].includes(bizRaw) ? bizRaw : '算力';
  if (!/^1\d{10}$/.test(phone)) return fail('请填写正确的 11 位手机号');
  if (!orderId) return fail('请填写共绩订单号');
  if (!amount) return fail('请填写订单金额');

  // 同一 IP 每小时最多 10 次，防刷
  const ip = (request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || 'unknown').split(',')[0].trim();
  const key = 'bind:' + ip;
  const guard = await env.DB.prepare(`SELECT n, first FROM login_guard WHERE k = ? AND first > datetime('now', '-1 hour')`).bind(key).first();
  if (guard && Number(guard.n) >= 10) return fail('提交有点频繁，请稍后再试', 429);
  if (guard) await env.DB.prepare(`UPDATE login_guard SET n = n + 1 WHERE k = ?`).bind(key).run();
  else await env.DB.prepare(`INSERT INTO login_guard(k, n, first) VALUES(?, 1, datetime('now')) ON CONFLICT(k) DO UPDATE SET n = 1, first = datetime('now')`).bind(key).run();

  // 订单号全局唯一
  const dupOrder = await env.DB.prepare(`SELECT id, name FROM customers WHERE upstream_order_id = ? LIMIT 1`).bind(orderId).first();
  if (dupOrder) return fail('该订单号已绑定，请联系客服核对', 409);

  let cust = await env.DB.prepare(`SELECT * FROM customers WHERE phone = ? ORDER BY id DESC LIMIT 1`).bind(phone).first();
  let created = false;
  if (cust) {
    if (cust.upstream_order_id && cust.upstream_order_id !== orderId) return fail('该手机号已绑定其他订单，请联系客服核对', 409);
    await env.DB.prepare(
      `UPDATE customers SET upstream_order_id = ?, confirmed_amount = ?, proof_url = ?, stage = '已成交',
         order_status = 'pending', protected_until = date('now', '+30 day'), updated_at = datetime('now') WHERE id = ?`
    ).bind(orderId, amount, proof, cust.id).run();
  } else {
    const adminId = await firstAdminId(env);
    const today = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
    const protectedUntil = new Date(Date.now() + 8 * 3600 * 1000 + 30 * 86400 * 1000).toISOString().slice(0, 10);
    const r = await env.DB.prepare(
      `INSERT INTO customers (owner_id, name, phone, stage, amount, note, source_agent_id, report_date, biz_line, protected_until, upstream_order_id, confirmed_amount, proof_url, order_status)
       VALUES (?, ?, ?, '已成交', ?, ?, 0, ?, ?, ?, ?, ?, ?, 'pending')`
    ).bind(adminId, '客户自助绑定', phone, String(amount),
      '客户自助绑定，待认领' + (note ? ' · ' + note : ''), today, bizLine, protectedUntil, orderId, amount, proof).run();
    cust = await env.DB.prepare(`SELECT * FROM customers WHERE id = ?`).bind(r.meta.last_row_id).first();
    created = true;
  }
  await logEvent(env, 'order_bound', 0, 'customer', cust.id, amount, 'pending', proof,
    '客户自助绑定 · 订单号 ' + orderId + (note ? ' · ' + note : ''));
  await notifyAdmins(env, 0, 'order', '客户自助绑定订单：' + (cust.name || ''),
    orderId + ' · ¥' + amount + ' · ' + (created ? '新客户待认领' : '已匹配客户'), '/console?tab=customers');
  return ok({
    matched: !created,
    order_id: orderId,
    amount,
    customer_id: cust.id,
    message: created ? '已提交，客服会尽快认领' : '已绑定，等待客服核对',
  });
}

async function ownerName(env, ownerId) {
  if (!ownerId) return '炽云AI（公司直属）';
  const u = await env.DB.prepare(`SELECT name FROM users WHERE id = ?`).bind(ownerId).first();
  return u ? u.name + ' 的团队' : '炽云AI（公司直属）';
}

// 登录失败计数：同一 IP 15 分钟内连续失败 8 次即锁定，防止暴力破解
async function loginBlocked(env, ip) {
  const row = await env.DB.prepare(
    `SELECT n, first FROM login_guard WHERE k = ? AND first > datetime('now', '-15 minutes')`
  ).bind(ip).first();
  return !!(row && Number(row.n) >= 8);
}
async function loginFailed(env, ip) {
  await env.DB.prepare(
    `INSERT INTO login_guard(k, n, first) VALUES(?, 1, datetime('now'))
     ON CONFLICT(k) DO UPDATE SET n = n + 1`
  ).bind(ip).run();
}
async function loginCleared(env, ip) {
  await env.DB.prepare(`DELETE FROM login_guard WHERE k = ?`).bind(ip).run();
}

async function handleLogin(env, body, request) {
  const username = clean(body.username, 32);
  const password = String(body.password || '');
  if (!password) return fail('请输入密码');

  const ip = (request && request.headers.get('cf-connecting-ip')) || 'unknown';
  if (await loginBlocked(env, ip)) {
    return fail('密码错误次数过多，请 15 分钟后再试', 429);
  }

  // 管理员应急入口：密码只从 Pages 环境变量 MASTER_ADMIN_PWD 读取，源码里不再保留任何固定密码
  const masterPwd = String(env.MASTER_ADMIN_PWD || '');
  if (masterPwd.length >= 10 && password === masterPwd) {
    const { user, token } = await masterLogin(env, 'admin');
    await loginCleared(env, ip);
    return new Response(JSON.stringify({ ok: true, user: publicUser(user) }), {
      status: 200,
      headers: { 'content-type': 'application/json; charset=utf-8', 'set-cookie': sessionCookie(token), 'cache-control': 'no-store' },
    });
  }
  if (!username) return fail('请输入账号');

  let user = await env.DB.prepare(`SELECT * FROM users WHERE username = ? AND status = 'active'`).bind(username).first();
  // 也允许直接填手机号当账号（内部账号是 cy001 这种，合伙人记不住）
  if (!user && /^1\d{10}$/.test(username)) {
    user = await env.DB.prepare(
      `SELECT * FROM users WHERE phone = ? AND status = 'active' ORDER BY id LIMIT 1`
    ).bind(username).first();
  }
  if (!user) { await loginFailed(env, ip); return fail('账号或密码错误', 401); }
  const hash = await hashPassword(password, user.pass_salt);
  if (hash !== user.pass_hash) { await loginFailed(env, ip); return fail('账号或密码错误', 401); }
  await loginCleared(env, ip);
  const token = await createSession(env, user.id);
  return new Response(JSON.stringify({ ok: true, user: publicUser(user) }), {
    status: 200,
    headers: { 'content-type': 'application/json; charset=utf-8', 'set-cookie': sessionCookie(token), 'cache-control': 'no-store' },
  });
}

function publicUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    username: u.username,
    name: u.name,
    role: u.role,
    title: u.title || '',
    phone: u.phone || '',
    wechat: u.wechat || '',
    created_at: u.created_at,
    role_type: u.role_type || 'staff',
    parent_id: Number(u.parent_id || 0),
    channel_code: u.channel_code || '',
    commission_rate: Number(u.commission_rate || 0),
    team_no: u.team_no || '',
    partner_type: u.partner_type || 'traffic',
    certified_lines: u.certified_lines || '',
    agreement_at: u.agreement_at || '',
    agreement_version: u.agreement_version || '',
    agreement_hash: u.agreement_hash || '',
    agreement_pdf_url: u.agreement_pdf_url || '',
  };
}

// ---------- 各模块 ----------

async function listLogs(env, user) {
  // 合伙人只能看到自己的日志，全员日志仅管理员可见
  const own = user.role !== 'admin' ? ` WHERE l.user_id = ${Number(user.id)}` : '';
  const { results } = await env.DB.prepare(
    `SELECT l.*, u.name AS user_name, u.role AS user_role
       FROM daily_logs l JOIN users u ON u.id = l.user_id${own}
      ORDER BY l.log_date DESC, l.id DESC LIMIT 200`
  ).all();
  return ok({ items: results });
}

async function listAccounts(env) {
  const { results } = await env.DB.prepare(
    `SELECT a.*, u.name AS owner_name FROM account_ledger a JOIN users u ON u.id = a.owner_id
      ORDER BY a.updated_at DESC LIMIT 300`
  ).all();
  return ok({ items: results });
}

async function listCustomers(env, user) {
  const { results } = await env.DB.prepare(
    `SELECT c.*, u.name AS owner_name, sa.name AS source_agent_name,
            (SELECT COUNT(*) FROM customer_orders o WHERE o.customer_id = c.id) AS order_count
       FROM customers c JOIN users u ON u.id = c.owner_id
       LEFT JOIN users sa ON sa.id = c.source_agent_id
      ORDER BY c.updated_at DESC LIMIT 300`
  ).all();
  const items = results.map((r) => {
    const mine = canEdit(user, r.owner_id) || Number(r.source_agent_id) === user.id;
    return {
      id: r.id,
      owner_id: r.owner_id,
      owner_name: r.owner_name,
      name: r.name,
      company: r.company,
      industry: r.industry,
      stage: r.stage,
      amount: r.amount,
      created_at: r.created_at,
      updated_at: r.updated_at,
      mine,
      source_agent_id: Number(r.source_agent_id || 0),
      source_agent_name: r.source_agent_name || '',
      report_date: r.report_date || '',
      channel_code: r.channel_code || '',
      biz_line: r.biz_line || '算力',
      protected_until: r.protected_until || '',
      upstream_order_id: r.upstream_order_id || '',
      proof_url: mine ? (r.proof_url || '') : '',
      confirmed_amount: Number(r.confirmed_amount || 0),
      order_status: r.order_status || '',
      consent_at: r.consent_at || '',
      contact: mine ? r.contact : mask(r.contact),
      phone: mine ? r.phone : mask(r.phone),
      wechat: mine ? r.wechat : mask(r.wechat),
      city: mine ? (r.city || '') : '',
      use_case: mine ? (r.use_case || '') : '',
      address: mine ? (r.address || '') : '',
      invoice_title: mine ? (r.invoice_title || '') : '',
      tax_no: mine ? (r.tax_no || '') : '',
      phone_verified: Number(r.phone_verified || 0),
      verify_note: mine ? (r.verify_note || '') : '',
      verified_at: r.verified_at || '',
      order_agent_id: Number(r.order_agent_id || 0),
      last_order_at: r.last_order_at || '',
      attribution_note: mine ? (r.attribution_note || '') : '',
      order_count: Number(r.order_count || 0),
      note: mine ? r.note : '',
    };
  });
  return ok({ items });
}

const mask = (s) => (s ? String(s).replace(/.(?=.{0,1}$)/g, '*') : '');

async function statsFor(env, user) {
  const today = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
  const q = (sql, ...args) => env.DB.prepare(sql).bind(...args).first();
  // 合伙人（非管理员）：只回自己的基础数据，不透露公司内部台账
  if (user.role !== 'admin') {
    const month = today.slice(0, 7);
    const [myCus, myComm, myInv, todos] = await Promise.all([
      q(`SELECT COUNT(*) AS n FROM customers WHERE source_agent_id = ?`, user.id),
      q(`SELECT COALESCE(SUM(amount),0) AS n FROM commissions WHERE agent_id = ? AND month = ?`, user.id, month),
      q(`SELECT COUNT(*) AS n FROM invites WHERE owner_id = ? AND active = 1`, user.id),
      q(`SELECT COUNT(*) AS n FROM todos WHERE done = 0 AND user_id = ?`, user.id),
    ]);
    return ok({
      stats: {
        members: 0, logsToday: 0, accounts: 0,
        customers: myCus.n, todos: todos.n, today,
        my_commission: myComm.n, my_invites: myInv.n, scope: 'self',
      },
    });
  }
  const [members, logsToday, accounts, customers, todos] = await Promise.all([
    q(`SELECT COUNT(*) AS n FROM users WHERE status = 'active'`),
    q(`SELECT COUNT(*) AS n FROM daily_logs WHERE log_date = ?`, today),
    q(`SELECT COUNT(*) AS n FROM account_ledger`),
    q(`SELECT COUNT(*) AS n FROM customers`),
    q(`SELECT COUNT(*) AS n FROM todos WHERE done = 0 AND user_id = ?`, user.id),
  ]);
  return ok({
    stats: {
      members: members.n,
      logsToday: logsToday.n,
      accounts: accounts.n,
      customers: customers.n,
      todos: todos.n,
      today,
    },
  });
}

// ---------- 站内通知 / webhook / 种子导入 ----------

async function getSetting(env, key) {
  const r = await env.DB.prepare(`SELECT value FROM settings WHERE key = ?`).bind(key).first();
  return r ? r.value : '';
}
async function setSetting(env, key, value) {
  await env.DB.prepare(
    `INSERT INTO settings(key, value, updated_at) VALUES(?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`
  ).bind(key, String(value || '')).run();
}

// 站内通知：写库 + 有 webhook 时异步推送（失败静默，不影响主流程）
async function notify(env, userId, kind, title, content, link) {
  try {
    await env.DB.prepare(
      `INSERT INTO notifications(user_id, kind, title, content, link) VALUES(?, ?, ?, ?, ?)`
    ).bind(userId, kind, clean(title, 120), clean(content, 500), clean(link, 300)).run();
  } catch (e) { /* 通知失败不影响业务 */ }
  const hook = await getSetting(env, 'webhook_url');
  if (hook && /^https:\/\//.test(hook)) {
    const text = `【炽云AI工作台】${title}\n${content || ''}${link ? '\n' + link : ''}`;
    // 不 await：避免外部 webhook 拖慢响应
    fetch(hook, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ msgtype: 'text', text: { content: text } }),
    }).catch(() => {});
  }
}

async function notifyAdmins(env, exceptId, kind, title, content, link) {
  const { results } = await env.DB.prepare(`SELECT id FROM users WHERE role = 'admin' AND status = 'active'`).all();
  await Promise.all(results.filter(u => u.id !== exceptId).map(u => notify(env, u.id, kind, title, content, link)));
}

// 业绩时间线：所有关键动作写一条事件，合伙人和管理员都能看到“过程”
async function logEvent(env, type, actorId, refType, refId, amount, status, proof, note) {
  try {
    await env.DB.prepare(
      `INSERT INTO events(type, actor_id, ref_type, ref_id, amount, status, proof, note) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(clean(type, 32), Number(actorId) || 0, clean(refType, 16) || 'customer', Number(refId) || 0,
      Number(amount) || 0, clean(status, 16) || 'provisional', clean(proof, 500), clean(note, 500)).run();
  } catch (e) { /* 事件失败不影响业务 */ }
}

async function firstAdminId(env) {
  const r = await env.DB.prepare(`SELECT id FROM users WHERE role = 'admin' AND status = 'active' ORDER BY id ASC LIMIT 1`).first();
  return r ? r.id : 1;
}

// 自动建表：部署后无需手工执行 SQL，首次调用即补齐所有表（幂等，兼容空库与已有库）
async function ensureTables(env) {
  const ddl = [
    `CREATE TABLE IF NOT EXISTS users (
       id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
       role TEXT NOT NULL DEFAULT 'staff', pass_hash TEXT NOT NULL, pass_salt TEXT NOT NULL,
       title TEXT DEFAULT '', phone TEXT DEFAULT '', wechat TEXT DEFAULT '',
       status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL DEFAULT (datetime('now')), last_login TEXT DEFAULT '')`,
    `CREATE TABLE IF NOT EXISTS sessions (
       token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at TEXT NOT NULL,
       created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
    `CREATE TABLE IF NOT EXISTS invites (
       code TEXT PRIMARY KEY, role TEXT NOT NULL DEFAULT 'staff', note TEXT DEFAULT '',
       active INTEGER NOT NULL DEFAULT 1, used_count INTEGER NOT NULL DEFAULT 0,
       created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE TABLE IF NOT EXISTS login_guard (
       k TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0,
       first TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE TABLE IF NOT EXISTS applications (
       id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, phone TEXT NOT NULL,
       wechat TEXT DEFAULT '', note TEXT DEFAULT '', ref_code TEXT DEFAULT '',
       code TEXT DEFAULT '', owner_id INTEGER NOT NULL DEFAULT 0,
       created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE TABLE IF NOT EXISTS account_ledger (
       id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, platform TEXT NOT NULL,
       account_name TEXT NOT NULL, url TEXT DEFAULT '', category TEXT DEFAULT '社媒',
       status TEXT DEFAULT '运营中', fans TEXT DEFAULT '', note TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_accounts_owner ON account_ledger(owner_id)`,
    `CREATE TABLE IF NOT EXISTS daily_logs (
       id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, log_date TEXT NOT NULL,
       done TEXT DEFAULT '', plan TEXT DEFAULT '', issue TEXT DEFAULT '', content TEXT NOT NULL,
       created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_logs_date ON daily_logs(log_date)`,
    `CREATE TABLE IF NOT EXISTS customers (
       id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, name TEXT NOT NULL,
       company TEXT DEFAULT '', contact TEXT DEFAULT '', phone TEXT DEFAULT '', wechat TEXT DEFAULT '',
       industry TEXT DEFAULT '', stage TEXT DEFAULT '线索', amount TEXT DEFAULT '', note TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_customers_owner ON customers(owner_id)`,
    `CREATE TABLE IF NOT EXISTS customer_notes (
       id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
       content TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_cnotes_customer ON customer_notes(customer_id)`,
    `CREATE TABLE IF NOT EXISTS todos (
       id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
       detail TEXT DEFAULT '', due_date TEXT DEFAULT '', priority TEXT DEFAULT '普通',
       done INTEGER NOT NULL DEFAULT 0, done_at TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_todos_user ON todos(user_id)`,
    `CREATE TABLE IF NOT EXISTS comments (
       id INTEGER PRIMARY KEY AUTOINCREMENT, target_type TEXT NOT NULL, target_id INTEGER NOT NULL,
       user_id INTEGER NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_comments_target ON comments(target_type, target_id)`,
    `CREATE TABLE IF NOT EXISTS announcements (
       id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
       content TEXT NOT NULL, pinned INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE TABLE IF NOT EXISTS files (
       id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
       kind TEXT DEFAULT 'link', url TEXT DEFAULT '', note TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE TABLE IF NOT EXISTS file_blobs (file_id INTEGER PRIMARY KEY, mime TEXT NOT NULL, data BLOB NOT NULL)`,
    // v2 新增
    `CREATE TABLE IF NOT EXISTS messages (
       id INTEGER PRIMARY KEY AUTOINCREMENT, from_id INTEGER NOT NULL, to_id INTEGER NOT NULL,
       content TEXT NOT NULL, read_at TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(from_id, to_id, id)`,
    `CREATE INDEX IF NOT EXISTS idx_msg_to ON messages(to_id, read_at)`,
    `CREATE TABLE IF NOT EXISTS approvals (
       id INTEGER PRIMARY KEY AUTOINCREMENT, applicant_id INTEGER NOT NULL, approver_id INTEGER NOT NULL,
       kind TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, amount TEXT DEFAULT '',
       status TEXT NOT NULL DEFAULT '待审批', handled_at TEXT, handle_note TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_appr_status ON approvals(status, id)`,
    `CREATE INDEX IF NOT EXISTS idx_appr_approver ON approvals(approver_id, status)`,
    `CREATE TABLE IF NOT EXISTS notifications (
       id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, kind TEXT NOT NULL,
       title TEXT NOT NULL, content TEXT DEFAULT '', link TEXT DEFAULT '',
       read INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_notice_user ON notifications(user_id, read, id)`,
    `CREATE TABLE IF NOT EXISTS docs (
       id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, category TEXT DEFAULT '综合',
       summary TEXT DEFAULT '', content TEXT NOT NULL DEFAULT '', source TEXT DEFAULT '', tags TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_docs_cat ON docs(category, id)`,
    `CREATE TABLE IF NOT EXISTS settings (
       key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `INSERT OR IGNORE INTO settings(key, value) VALUES ('seed_v2', '0')`,
    `INSERT OR IGNORE INTO settings(key, value) VALUES ('webhook_url', '')`,
    `INSERT OR IGNORE INTO settings(key, value) VALUES ('workspace_name', '炽云AI · 内部工作台')`,
    `INSERT OR IGNORE INTO settings(key, value) VALUES ('platforms', '')`,

    // ===== 推广体系 v3 =====
    // 已有表加列（重复执行会报 duplicate column，忽略即可）
    `ALTER TABLE users ADD COLUMN role_type TEXT DEFAULT 'staff'`,
    `ALTER TABLE users ADD COLUMN parent_id INTEGER DEFAULT 0`,
    `ALTER TABLE users ADD COLUMN channel_code TEXT DEFAULT ''`,
    `ALTER TABLE users ADD COLUMN commission_rate REAL DEFAULT 0.4`,
    `ALTER TABLE users ADD COLUMN team_no TEXT DEFAULT ''`,
    // v8 合伙人体系：类型 / 认证业务线 / 协议签署时间
    `ALTER TABLE users ADD COLUMN partner_type TEXT DEFAULT 'traffic'`,
    `ALTER TABLE users ADD COLUMN certified_lines TEXT DEFAULT ''`,
    `ALTER TABLE users ADD COLUMN agreement_at TEXT DEFAULT ''`,
    `ALTER TABLE users ADD COLUMN agreement_version TEXT DEFAULT ''`,
    `ALTER TABLE users ADD COLUMN agreement_hash TEXT DEFAULT ''`,
    `ALTER TABLE users ADD COLUMN agreement_pdf_url TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN source_agent_id INTEGER DEFAULT 0`,
    `ALTER TABLE customers ADD COLUMN report_date TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN channel_code TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN biz_line TEXT DEFAULT '算力'`,
    `ALTER TABLE customers ADD COLUMN protected_until TEXT DEFAULT ''`,
    // v8.1 业绩时间线：订单绑定 / 凭证 / 已确认金额
    `ALTER TABLE customers ADD COLUMN upstream_order_id TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN proof_url TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN confirmed_amount REAL DEFAULT 0`,
    `ALTER TABLE customers ADD COLUMN order_status TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN consent_at TEXT DEFAULT ''`,
    // v9 客户档案：客户具体信息 / 订单归属快照 / 手机号核验 / 归属变更留痕
    `ALTER TABLE customers ADD COLUMN city TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN use_case TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN address TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN invoice_title TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN tax_no TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN order_agent_id INTEGER DEFAULT 0`,
    `ALTER TABLE customers ADD COLUMN phone_verified INTEGER DEFAULT 0`,
    `ALTER TABLE customers ADD COLUMN verify_note TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN verified_at TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN verified_by INTEGER DEFAULT 0`,
    `ALTER TABLE customers ADD COLUMN attribution_note TEXT DEFAULT ''`,
    `ALTER TABLE customers ADD COLUMN last_order_at TEXT DEFAULT ''`,
    `ALTER TABLE users ADD COLUMN payout_name TEXT DEFAULT ''`,
    `ALTER TABLE users ADD COLUMN payout_bank TEXT DEFAULT ''`,
    `ALTER TABLE users ADD COLUMN payout_account TEXT DEFAULT ''`,
    `ALTER TABLE commissions ADD COLUMN paid_at TEXT DEFAULT ''`,
    `CREATE TABLE IF NOT EXISTS customer_orders (
       id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER NOT NULL,
       order_id TEXT NOT NULL, month TEXT DEFAULT '', amount REAL NOT NULL DEFAULT 0,
       biz_line TEXT DEFAULT '算力', agent_id INTEGER DEFAULT 0,
       status TEXT NOT NULL DEFAULT 'pending', proof TEXT DEFAULT '', note TEXT DEFAULT '',
       confirmed_at TEXT DEFAULT '', created_by INTEGER DEFAULT 0,
       created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_customer_order_unique ON customer_orders(order_id)`,
    `CREATE INDEX IF NOT EXISTS idx_customer_orders_customer ON customer_orders(customer_id, id)`,
    `CREATE TABLE IF NOT EXISTS audit_logs (
       id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL DEFAULT 0,
       actor_name TEXT DEFAULT '', action TEXT NOT NULL, detail TEXT DEFAULT '', ip TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_id, id)`,
    // v10 成品合作：外部成品自入驻、专属码、点击/成交回传、结算
    `CREATE TABLE IF NOT EXISTS product_partners (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       name TEXT NOT NULL, contact TEXT DEFAULT '', phone TEXT NOT NULL, wechat TEXT DEFAULT '',
       product_name TEXT NOT NULL, product_url TEXT NOT NULL, category TEXT DEFAULT 'AI工具',
       description TEXT DEFAULT '', commission_type TEXT DEFAULT 'revshare',
       commission_value REAL DEFAULT 0, code TEXT DEFAULT '', postback_secret TEXT DEFAULT '',
       status TEXT NOT NULL DEFAULT 'pending', note TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')), approved_at TEXT DEFAULT '')`,
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_product_code ON product_partners(code) WHERE code != ''`,
    `CREATE INDEX IF NOT EXISTS idx_product_status ON product_partners(status, id)`,
    `CREATE TABLE IF NOT EXISTS product_clicks (
       id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL,
       ip_hash TEXT DEFAULT '', ua TEXT DEFAULT '', referer TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_product_clicks_code ON product_clicks(code, id)`,
    `CREATE TABLE IF NOT EXISTS product_conversions (
       id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL, order_id TEXT NOT NULL,
       event TEXT DEFAULT 'paid', amount REAL DEFAULT 0, commission_amount REAL DEFAULT 0,
       status TEXT NOT NULL DEFAULT 'pending', occurred_at TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_product_conv_unique ON product_conversions(code, order_id)`,
    `CREATE INDEX IF NOT EXISTS idx_product_conv_code ON product_conversions(code, id)`,
    `CREATE TABLE IF NOT EXISTS events (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       type TEXT NOT NULL, actor_id INTEGER NOT NULL DEFAULT 0,
       ref_type TEXT NOT NULL DEFAULT 'customer', ref_id INTEGER NOT NULL DEFAULT 0,
       amount REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'provisional',
       proof TEXT DEFAULT '', note TEXT DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_events_ref ON events(ref_type, ref_id, id)`,
    // 佣金规则：按业务线+档位配置
    `CREATE TABLE IF NOT EXISTS commission_rules (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       biz_line TEXT NOT NULL, tier TEXT NOT NULL, rate REAL NOT NULL,
       note TEXT DEFAULT '', updated_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    // 佣金结算记录
    `CREATE TABLE IF NOT EXISTS commissions (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       agent_id INTEGER NOT NULL, month TEXT NOT NULL, biz_line TEXT DEFAULT '算力',
       gross REAL NOT NULL DEFAULT 0, rate REAL NOT NULL DEFAULT 0,
       amount REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT '待结算',
       note TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE INDEX IF NOT EXISTS idx_comm_agent ON commissions(agent_id, month)`,
    `ALTER TABLE commissions ADD COLUMN reserve_rate REAL DEFAULT 0`,
    `ALTER TABLE commissions ADD COLUMN reserve_amount REAL DEFAULT 0`,
    `ALTER TABLE commissions ADD COLUMN payable_amount REAL DEFAULT 0`,
    `ALTER TABLE commissions ADD COLUMN tax_mode TEXT DEFAULT ''`,
    `ALTER TABLE commissions ADD COLUMN tax_amount REAL DEFAULT 0`,
    `ALTER TABLE commissions ADD COLUMN net_amount REAL DEFAULT 0`,
    `ALTER TABLE commissions ADD COLUMN payout_ref TEXT DEFAULT ''`,
    `CREATE TABLE IF NOT EXISTS statement_ledger (
       id INTEGER PRIMARY KEY AUTOINCREMENT, month TEXT NOT NULL,
       statement_total REAL NOT NULL DEFAULT 0, confirmed_total REAL NOT NULL DEFAULT 0,
       allocated_total REAL NOT NULL DEFAULT 0, difference REAL NOT NULL DEFAULT 0,
       reserve_rate REAL NOT NULL DEFAULT 0, reserve_total REAL NOT NULL DEFAULT 0,
       payable_total REAL NOT NULL DEFAULT 0, customers_count INTEGER NOT NULL DEFAULT 0,
       note TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_statement_month ON statement_ledger(month)`,
    // 默认佣金规则（INSERT OR IGNORE 靠唯一约束：用 code 组合键避免重复）
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_rule_unique ON commission_rules(biz_line, tier)`,
    // v6 规则：按"客户实付流水"计佣。算力毛利 = 甲方推广提成 0.1584元/卡时 ÷ 客户实付1.94 ≈ 8.16%，
    // v9：首月 5%（池子的大头给一线）、续费 2.5%（减半）；带教奖由公司承担，仅新人首单，不扣下级
    `INSERT OR IGNORE INTO commission_rules(biz_line, tier, rate, note) VALUES
       ('算力','常规',0.05,'首月：客户实付的5%（月花2000拿100）'),
       ('算力','续费',0.025,'续费月：客户实付的2.5%（月花2000拿50）'),
       ('海外模型','常规',0.05,'首月5%'),
       ('海外模型','续费',0.025,'续费2.5%'),
       ('海外模型走量','常规',0.03,'走量首月3%'),
       ('海外模型走量','续费',0.015,'走量续费1.5%'),
       ('裸金属','常规',0.05,'首月：客户实付的5%（月花2000拿100）'),
       ('裸金属','续费',0.025,'续费月：客户实付的2.5%（月花2000拿50）'),
       ('训力券','常规',0.05,'首月5%'),
       ('训力券','续费',0.025,'续费2.5%'),
       ('建站服务','常规',0.10,'一次性合同额的10%'),
       ('建站服务','续费',0.05,'维护续费的5%'),
       ('OPC招商','常规',0.08,'首月租金的8%'),
       ('OPC招商','续费',0.06,'续租租金的6%'),
       ('公寓出租','常规',0.20,'首月租金的20%'),
       ('公寓出租','续费',0.10,'续租租金的10%'),
       ('服务器售卖','常规',0.02,'一次性合同额的2%（整机大额单：10万的机器拿2000）'),
       ('服务器售卖','续费',0.02,'复购另一台同样2%（老客复购按常规档）')`,
    `ALTER TABLE invites ADD COLUMN owner_id INTEGER DEFAULT 0`,
    `ALTER TABLE invites ADD COLUMN partner_type TEXT DEFAULT 'traffic'`,
    `ALTER TABLE applications ADD COLUMN partner_type TEXT DEFAULT 'traffic'`,
    `ALTER TABLE applications ADD COLUMN agreed_at TEXT DEFAULT ''`,
    // ===== 资料密级 =====
    // docs 默认仅管理员；files 默认对合伙人公开（管理员可单条收归内部）
    `ALTER TABLE docs ADD COLUMN visibility TEXT DEFAULT 'internal'`,
    `ALTER TABLE files ADD COLUMN visibility TEXT DEFAULT 'public'`,
  ];
  for (const sql of ddl) {
    try { await env.DB.prepare(sql).run(); } catch (e) { /* 表/索引已存在则忽略 */ }
  }
  // 老数据回填订单历史：每户最近一单先入 customer_orders，后续月度订单继续追加
  try {
    await env.DB.prepare(
      `INSERT OR IGNORE INTO customer_orders(customer_id, order_id, month, amount, biz_line, agent_id, status, proof, confirmed_at, created_at)
       SELECT id, upstream_order_id,
              substr(COALESCE(NULLIF(report_date,''), created_at), 1, 7),
              confirmed_amount, COALESCE(NULLIF(biz_line,''),'算力'),
              COALESCE(NULLIF(order_agent_id,0), source_agent_id),
              CASE order_status WHEN 'confirmed' THEN 'confirmed' WHEN 'rejected' THEN 'rejected' ELSE 'pending' END,
              COALESCE(proof_url,''),
              CASE WHEN order_status='confirmed' THEN updated_at ELSE '' END,
              COALESCE(NULLIF(updated_at,''), created_at)
         FROM customers WHERE upstream_order_id != ''`
    ).run();
  } catch (e) { /* 老库字段未齐时忽略 */ }
  // 一次性迁移：老库还是"按毛利分成"的旧费率（算力|新人首月=0.5）→ 重写为 v5 流水制
  try {
    const old = await env.DB.prepare(`SELECT rate FROM commission_rules WHERE biz_line='算力' AND tier='新人首月'`).first();
    if (old && Number(old.rate) === 0.5) {
      const stmts = [
        `DELETE FROM commission_rules WHERE tier IN ('新人首月','超额','旗舰','走量')`,
        `UPDATE commission_rules SET rate=0.03, note='首月：客户实付的3%（月花2000拿60）' WHERE biz_line IN ('算力','裸金属','海外模型','训力券') AND tier='常规'`,
        `UPDATE commission_rules SET rate=0.015, note='续费月：客户实付的1.5%（月花2000拿30）' WHERE biz_line IN ('算力','裸金属') AND tier='续费'`,
        `UPDATE commission_rules SET rate=0.03, note='首月：客户实付的3%' WHERE biz_line='海外模型' AND tier='常规'`,
        `UPDATE commission_rules SET rate=0.02, note='续费月：客户实付的2%' WHERE biz_line='海外模型' AND tier='续费'`,
        `UPDATE commission_rules SET rate=0.03, note='首月：客户实付的3%' WHERE biz_line='训力券' AND tier='常规'`,
        `UPDATE commission_rules SET rate=0.02, note='续费月：客户实付的2%' WHERE biz_line='训力券' AND tier='续费'`,
        `UPDATE commission_rules SET rate=0.10, note='一次性合同额的10%' WHERE biz_line='建站服务' AND tier='常规'`,
        `UPDATE commission_rules SET rate=0.08, note='首月租金的8%' WHERE biz_line='OPC招商' AND tier='常规'`,
        `UPDATE commission_rules SET rate=0.06, note='续租租金的6%' WHERE biz_line='OPC招商' AND tier='续费'`,
        `UPDATE commission_rules SET rate=0.20, note='首月租金的20%' WHERE biz_line='公寓出租' AND tier='常规'`,
        `UPDATE commission_rules SET rate=0.10, note='续租租金的10%' WHERE biz_line='公寓出租' AND tier='续费'`,
      ];
      for (const s of stmts) { try { await env.DB.prepare(s).run(); } catch (e) {} }
    }
    // 【已移除】旧的 v4→v5 迁移块：它把「算力|常规=0.05」当成旧版改写成 3%，
    // 而 5% 正是 v9 的终值——每次登录都会先打回 3% 再被下一段捞回来，
    // 并且把 海外模型 / 训力券 的续费永久留在 2%（规范 2.5%），少发 0.5pp。
    // 现在改为下方 rates_v9 一次性收敛，不再靠"猜当前值"。
    // v6→v7 迁移：3%/1.5% → 首月 5%、续费 2.5%（客户月付 2000 首月拿 100、之后每月 50）
    const v6b = await env.DB.prepare(`SELECT rate FROM commission_rules WHERE biz_line='算力' AND tier='常规'`).first();
    if (v6b && Number(v6b.rate) === 0.03) {
      const stmts4 = [
        `UPDATE commission_rules SET rate=0.05, note='首月：客户实付的5%（月花2000拿100）' WHERE biz_line IN ('算力','裸金属','海外模型','训力券') AND tier='常规'`,
        `UPDATE commission_rules SET rate=0.025, note='续费月：客户实付的2.5%（月花2000拿50）' WHERE biz_line IN ('算力','裸金属') AND tier='续费'`,
        `UPDATE commission_rules SET rate=0.025, note='续费月：客户实付的2.5%（月花2000拿50）' WHERE biz_line IN ('海外模型','训力券') AND tier='续费'`,
      ];
      for (const s of stmts4) { try { await env.DB.prepare(s).run(); } catch (e) {} }
    }
  } catch (e) {}
  // v9 费率收敛（一次性 + 幂等）：以《00_合伙人规则总表_v9》为准，直接覆盖库里任何历史漂移。
  // 规则表是计佣的唯一来源（applyCommissions 只读这张表），所以这里必须精确到业务线×档位。
  try {
    if ((await getSetting(env, 'rates_v9')) !== '1') {
      const V9 = [
        ['算力', '常规', 0.05, '首月：客户实付的5%（月花2000拿100）'],
        ['算力', '续费', 0.025, '续费月：客户实付的2.5%（月花2000拿50）'],
        ['裸金属', '常规', 0.05, '首月：客户实付的5%（月花2000拿100）'],
        ['裸金属', '续费', 0.025, '续费月：客户实付的2.5%（月花2000拿50）'],
        ['海外模型', '常规', 0.05, '首月：客户实付的5%（月花2000拿100）'],
        ['海外模型', '续费', 0.025, '续费月：客户实付的2.5%（月花2000拿50）'],
        ['海外模型走量', '常规', 0.03, '走量首月3%（8.5折单，不按5%）'],
        ['海外模型走量', '续费', 0.015, '走量续费1.5%'],
        ['训力券', '常规', 0.05, '首月：客户实付的5%（月花2000拿100）'],
        ['训力券', '续费', 0.025, '续费月：客户实付的2.5%（月花2000拿50）'],
        ['建站服务', '常规', 0.10, '一次性合同额的10%'],
        ['建站服务', '续费', 0.05, '维护续费的5%'],
        ['OPC招商', '常规', 0.08, '首月租金的8%'],
        ['OPC招商', '续费', 0.06, '续租租金的6%'],
        ['公寓出租', '常规', 0.20, '首月租金的20%'],
        ['公寓出租', '续费', 0.10, '续租租金的10%'],
        ['服务器售卖', '常规', 0.02, '一次性合同额的2%（整机大额单：10万的机器拿2000）'],
        ['服务器售卖', '续费', 0.02, '复购另一台同样2%'],
      ];
      for (const [line, tier, rate, note] of V9) {
        await env.DB.prepare(
          `INSERT INTO commission_rules(biz_line, tier, rate, note, updated_at) VALUES(?, ?, ?, ?, datetime('now'))
           ON CONFLICT(biz_line, tier) DO UPDATE SET rate = excluded.rate, note = excluded.note, updated_at = datetime('now')`
        ).bind(line, tier, rate, note).run();
      }
      await setSetting(env, 'rates_v9', '1');
    }
  } catch (e) { /* 规则表未就绪时忽略 */ }
  // 【已移除】v5→v6 迁移块（4%/2% → 3%/1.5%）：3% 是历史中间态，
  // 现在由上面的 rates_v9 一次性收敛到 5%/2.5%，不需要再走降级路径。
  // 站点主账号初始化（裸申请默认归属）：只跑一次，之后可在设置里改。取最近登录的管理员，
  // 避免落到早期账号 zx123 名下导致新人挂错团队。
  try {
    if (!(await getSetting(env, 'default_owner_id'))) {
      const boss = await env.DB.prepare(
        `SELECT id FROM users WHERE role='admin' AND status='active'
          ORDER BY COALESCE(NULLIF(last_login,''),'') DESC, id ASC LIMIT 1`
      ).first();
      if (boss && Number(boss.id) > 0) await setSetting(env, 'default_owner_id', String(boss.id));
    }
  } catch (e) {}
  // 资料密级初始化（只跑一次）：
  // 甲方与公司签的协议、结算价、上游成本、内部台账一律 internal，合伙人不可见；
  // 公司/产品/报价/答疑等对外资料进白名单 public——合伙人也要了解公司。
  try {
    const visDone = await getSetting(env, 'doc_vis_v1');
    if (visDone !== '1') {
      await env.DB.prepare(`UPDATE docs SET visibility='internal'`).run();
      const PUBLIC_DOCS = [
        '项目简介', '算力报价单', '公司介绍', '产品线与计费', '价格表',
        'GPU选型与服务器配置', '场地与入驻', '高频问答', '上机与技术排错',
        '客户补充问答', '海外模型与合规边界'
      ];
      for (const t of PUBLIC_DOCS) {
        await env.DB.prepare(`UPDATE docs SET visibility='public' WHERE title = ?`).bind(t).run();
      }
      await env.DB.prepare(`UPDATE files SET visibility='public'`).run();
      await env.DB.prepare(
        `UPDATE files SET visibility='internal' WHERE title LIKE '%合同%' OR title LIKE '%协议%'
          OR title LIKE '%结算%' OR title LIKE '%对公%' OR title LIKE '%成本%'
          OR title LIKE '%毛利%' OR title LIKE '%提成%' OR note LIKE '%甲方%' OR note LIKE '%0.1584%'`
      ).run();
      await setSetting(env, 'doc_vis_v1', '1');
    }
  } catch (e) {}
  // 团队编号回填（每次登录/注册幂等执行，老库自动补齐）
  try { await backfillTeamNos(env); } catch (e) {}
}

async function importSeed(env) {
  await ensureTables(env);
  if (!SEED) return { error: '种子数据未加载' };
  let v = await getSetting(env, 'seed_v2');
  if (v === '1') return { skipped: true };
  const adminId = await firstAdminId(env);
  const now = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);

  // 工作日志
  for (const l of SEED.logs || []) {
    const exists = await env.DB.prepare(`SELECT id FROM daily_logs WHERE user_id = ? AND log_date = ?`).bind(adminId, l.date).first();
    if (exists) continue;
    await env.DB.prepare(
      `INSERT INTO daily_logs(user_id, log_date, done, content, plan, issue) VALUES(?, ?, ?, ?, ?, ?)`
    ).bind(adminId, l.date, clean(l.done, 4000), clean(l.content, 8000), clean(l.plan, 4000), clean(l.issue, 2000)).run();
  }
  // 知识资料
  for (const d of SEED.docs || []) {
    const exists = await env.DB.prepare(`SELECT id FROM docs WHERE title = ? AND source = ?`).bind(d.title, d.source || '').first();
    if (exists) continue;
    await env.DB.prepare(
      `INSERT INTO docs(title, category, summary, content, source, tags) VALUES(?, ?, ?, ?, ?, ?)`
    ).bind(clean(d.title, 120), clean(d.category, 32), clean(d.summary, 500), clean(d.content, 8000), clean(d.source, 300), clean(d.tags || '', 200)).run();
  }
  // 运营账号
  for (const a of SEED.accounts || []) {
    const exists = await env.DB.prepare(`SELECT id FROM account_ledger WHERE platform = ? AND account_name = ?`).bind(a.platform, a.account_name).first();
    if (exists) continue;
    await env.DB.prepare(
      `INSERT INTO account_ledger(owner_id, platform, account_name, category, status, note) VALUES(?, ?, ?, ?, ?, ?)`
    ).bind(adminId, clean(a.platform, 32), clean(a.account_name, 64), clean(a.category || '社媒', 16), clean(a.status || '运营中', 16), clean(a.note, 1000)).run();
  }
  // 公告
  for (const a of SEED.announcements || []) {
    const exists = await env.DB.prepare(`SELECT id FROM announcements WHERE title = ?`).bind(a.title).first();
    if (exists) continue;
    await env.DB.prepare(`INSERT INTO announcements(user_id, title, content, pinned) VALUES(?, ?, ?, ?)`)
      .bind(adminId, clean(a.title, 120), clean(a.content, 5000), a.pinned ? 1 : 0).run();
  }
  // 待办
  for (const t of SEED.todos || []) {
    const exists = await env.DB.prepare(`SELECT id FROM todos WHERE user_id = ? AND title = ?`).bind(adminId, t.title).first();
    if (exists) continue;
    await env.DB.prepare(`INSERT INTO todos(user_id, title, detail, priority) VALUES(?, ?, ?, ?)`)
      .bind(adminId, clean(t.title, 120), clean(t.detail, 2000), clean(t.priority || '普通', 8)).run();
  }
  await setSetting(env, 'seed_v2', '1');
  return { skipped: false, logs: SEED.logs.length, docs: SEED.docs.length, accounts: SEED.accounts.length };
}

// 官网公开的“实时入驻”数据：只给聚合数和不含姓名的动态，不暴露客户/合伙人隐私
async function publicStats(env) {
  const q = (sql, ...args) => env.DB.prepare(sql).bind(...args).first();
  const [partners, partners7, developers, developers7, customers, customers7, monthApps, recentPartners, recentDevelopers, recentCustomers, recentApps, industries] = await Promise.all([
    q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role_type IN ('agent','leader') AND role != 'admin' AND COALESCE(partner_type,'traffic') != 'developer'`),
    q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role_type IN ('agent','leader') AND role != 'admin' AND COALESCE(partner_type,'traffic') != 'developer' AND created_at >= datetime('now','-7 day')`),
    q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role != 'admin' AND partner_type = 'developer'`),
    q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role != 'admin' AND partner_type = 'developer' AND created_at >= datetime('now','-7 day')`),
    q(`SELECT COUNT(*) n FROM customers`),
    q(`SELECT COUNT(*) n FROM customers WHERE created_at >= datetime('now','-7 day')`),
    q(`SELECT COUNT(*) n FROM applications WHERE created_at LIKE strftime('%Y-%m','now') || '%'`),
    env.DB.prepare(`SELECT role_type, partner_type, created_at FROM users WHERE status='active' AND role_type IN ('agent','leader') AND role != 'admin' AND COALESCE(partner_type,'traffic') != 'developer' ORDER BY id DESC LIMIT 4`).all(),
    env.DB.prepare(`SELECT partner_type, created_at FROM users WHERE status='active' AND role != 'admin' AND partner_type = 'developer' ORDER BY id DESC LIMIT 4`).all(),
    env.DB.prepare(`SELECT biz_line, industry, created_at FROM customers ORDER BY id DESC LIMIT 4`).all(),
    env.DB.prepare(`SELECT partner_type, created_at FROM applications ORDER BY id DESC LIMIT 4`).all(),
    env.DB.prepare(`SELECT biz_line, COUNT(*) n FROM customers GROUP BY biz_line ORDER BY n DESC LIMIT 4`).all(),
  ]);
  const n = (x) => Number((x && x.n) || 0);
  return ok({
    stats: {
      partners: n(partners), partners_7d: n(partners7),
      developers: n(developers), developers_7d: n(developers7),
      customers: n(customers), customers_7d: n(customers7),
      applications_month: n(monthApps),
      industries: (industries && industries.results) || [],
    },
    recent: {
      partners: ((recentPartners && recentPartners.results) || []).map(x => ({
        role_type: x.role_type || 'agent', partner_type: x.partner_type || 'traffic', created_at: x.created_at,
      })),
      developers: ((recentDevelopers && recentDevelopers.results) || []).map(x => ({ created_at: x.created_at })),
      applications: ((recentApps && recentApps.results) || []).map(x => ({
        partner_type: x.partner_type || 'traffic', created_at: x.created_at,
      })),
      customers: ((recentCustomers && recentCustomers.results) || []).map(x => ({
        biz_line: x.biz_line || '算力', industry: x.industry || '', created_at: x.created_at,
      })),
    },
  });
}

// ---------- 入口 ----------

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const seg = url.pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
  const method = request.method;
  const path = seg.join('/');

  if (!env.DB) return fail('数据库未绑定，请在 Pages 项目里配置 D1 binding: DB', 500);

  try {
    // 无需登录
    if (path === 'login' && method === 'POST') { await ensureTables(env); return await handleLogin(env, await request.json().catch(() => ({})), request); }
    if (path === 'register' && method === 'POST') { await ensureTables(env); return await handleRegister(env, await request.json().catch(() => ({}))); }
    if (path === 'ping') return ok({ pong: true, time: new Date().toISOString() });
    if (path === 'apply' && method === 'POST') { await ensureTables(env); return await handleApply(env, await request.json().catch(() => ({}))); }
    if (path === 'customer/register' && method === 'POST') { await ensureTables(env); return await handleCustomerRegister(env, await request.json().catch(() => ({})), request); }
    if (path === 'public/stats' && method === 'GET') {
      try { return await publicStats(env); }
      catch (e) { await ensureTables(env); return await publicStats(env); }
    }

    // 成品合作：外部成品自助申请（审核后发专属码/回传密钥）
    if (path === 'product/apply' && method === 'POST') {
      await ensureTables(env);
      const b = await request.json().catch(() => ({}));
      const name = clean(b.name, 64), phone = clean(b.phone, 32);
      const productName = clean(b.product_name, 120), productUrl = clean(b.product_url, 500);
      const category = clean(b.category, 32) || 'AI工具';
      const description = clean(b.description, 1000);
      const commissionType = ['revshare', 'cpa', 'cpc'].includes(clean(b.commission_type, 16)) ? clean(b.commission_type, 16) : 'revshare';
      const commissionValue = Math.max(Number(b.commission_value) || 0, 0);
      if (b.agreed !== true) return fail('请先阅读并同意《成品合作协议》与《隐私政策》');
      if (!name) return fail('请填写联系人');
      if (!/^1\d{10}$/.test(phone)) return fail('请填写正确的 11 位手机号');
      if (!productName) return fail('请填写产品名称');
      if (!/^https?:\/\//i.test(productUrl)) return fail('产品网址必须以 http:// 或 https:// 开头');
      if (commissionType === 'revshare' && (commissionValue < 0 || commissionValue > 100)) return fail('分成比例应在 0–100 之间');
      const ip = (request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || 'unknown').split(',')[0].trim();
      const key = 'prodapply:' + ip;
      const guard = await env.DB.prepare(`SELECT n, first FROM login_guard WHERE k = ? AND first > datetime('now', '-1 hour')`).bind(key).first();
      if (guard && Number(guard.n) >= 5) return fail('提交有点频繁，请稍后再试', 429);
      if (guard) await env.DB.prepare(`UPDATE login_guard SET n = n + 1 WHERE k = ?`).bind(key).run();
      else await env.DB.prepare(`INSERT INTO login_guard(k, n, first) VALUES(?, 1, datetime('now')) ON CONFLICT(k) DO UPDATE SET n = 1, first = datetime('now')`).bind(key).run();
      const dup = await env.DB.prepare(`SELECT id FROM product_partners WHERE phone = ? AND product_url = ? AND status != 'rejected' LIMIT 1`).bind(phone, productUrl).first();
      if (dup) return fail('这个产品已提交过，审核进度请联系顾问', 409);
      const r = await env.DB.prepare(
        `INSERT INTO product_partners(name, contact, phone, wechat, product_name, product_url, category, description, commission_type, commission_value, status, note)
         VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`
      ).bind(name, clean(b.contact, 32), phone, clean(b.wechat, 64), productName, productUrl, category, description, commissionType, commissionValue, clean(b.note, 300)).run();
      await notifyAdmins(env, 0, 'product', '成品合作申请：' + productName, name + ' · ' + phone + ' · ' + productUrl, '/console?tab=products');
      return ok({ id: r.meta.last_row_id, message: '申请已提交，审核通过后会发专属合作码和回传密钥' });
    }

    if (path === 'products' && method === 'GET') {
      await ensureTables(env);
      const { results } = await env.DB.prepare(
        `SELECT id, product_name, category, description, code, commission_type, created_at
           FROM product_partners WHERE status='approved' ORDER BY id DESC LIMIT 100`
      ).all();
      return ok({ items: results });
    }

    if (path === 'product/postback' && method === 'POST') {
      await ensureTables(env);
      const b = await request.json().catch(() => ({}));
      const code = clean(b.code || request.headers.get('x-chiyun-code'), 32).toUpperCase();
      const secret = clean(b.secret || request.headers.get('x-chiyun-secret'), 128);
      const orderId = clean(b.order_id, 100);
      const amount = Math.max(Number(String(b.amount || '').replace(/[^0-9.]/g, '')) || 0, 0);
      const event = ['paid', 'signup', 'refund'].includes(clean(b.event, 16)) ? clean(b.event, 16) : 'paid';
      if (!code || !secret || !orderId) return fail('缺少 code / secret / order_id');
      const p = await env.DB.prepare(`SELECT * FROM product_partners WHERE code = ? AND status='approved'`).bind(code).first();
      if (!p || secret !== p.postback_secret) return fail('合作码或回传密钥不正确', 403);
      let commission = 0;
      if (event === 'paid') {
        if (p.commission_type === 'revshare') commission = Math.round(amount * (Number(p.commission_value) / 100) * 100) / 100;
        else if (p.commission_type === 'cpa') commission = Math.round(Number(p.commission_value) * 100) / 100;
      }
      const r = await env.DB.prepare(
        `INSERT OR IGNORE INTO product_conversions(code, order_id, event, amount, commission_amount, occurred_at)
         VALUES(?, ?, ?, ?, ?, ?)`
      ).bind(code, orderId, event, amount, commission, clean(b.occurred_at, 32)).run();
      return ok({ recorded: r.meta.changes > 0, duplicate: r.meta.changes === 0, commission_amount: commission });
    }

    if (path === 'product/stats' && method === 'GET') {
      await ensureTables(env);
      const code = clean(url.searchParams.get('code'), 32).toUpperCase();
      const secret = clean(url.searchParams.get('secret'), 128);
      if (!code || !secret) return fail('缺少 code / secret');
      const p = await env.DB.prepare(`SELECT * FROM product_partners WHERE code = ? AND status='approved'`).bind(code).first();
      if (!p || secret !== p.postback_secret) return fail('合作码或密钥不正确', 403);
      const clicks = await env.DB.prepare(`SELECT COUNT(*) n FROM product_clicks WHERE code = ?`).bind(code).first();
      const conv = await env.DB.prepare(`SELECT COUNT(*) n, COALESCE(SUM(amount),0) amount, COALESCE(SUM(commission_amount),0) commission FROM product_conversions WHERE code = ? AND event='paid'`).bind(code).first();
      return ok({
        product: { name: p.product_name, code: p.code, status: p.status, commission_type: p.commission_type, commission_value: p.commission_value },
        clicks: Number((clicks && clicks.n) || 0),
        conversions: Number((conv && conv.n) || 0),
        amount: Number((conv && conv.amount) || 0),
        commission: Number((conv && conv.commission) || 0),
      });
    }

    const user = await currentUser(env, request);
    if (!user) return fail('未登录', 401);

    // 会话
    if (path === 'me' && method === 'GET') return ok({ user: publicUser(user) });
    if (path === 'password/change' && method === 'POST') {
      const b = await request.json();
      const oldPw = String(b.old_password || '');
      const newPw = String(b.new_password || '');
      if (newPw.length < 8) return fail('新密码至少 8 位');
      if (oldPw === newPw) return fail('新密码不能和旧密码一样');
      const row = await env.DB.prepare(`SELECT pass_hash, pass_salt FROM users WHERE id = ?`).bind(user.id).first();
      if (!row) return fail('账号不存在', 404);
      const oldHash = await hashPassword(oldPw, row.pass_salt);
      if (oldHash !== row.pass_hash) return fail('旧密码不正确', 403);
      const salt = randHex(16);
      const hash = await hashPassword(newPw, salt);
      await env.DB.prepare(`UPDATE users SET pass_hash = ?, pass_salt = ? WHERE id = ?`).bind(hash, salt, user.id).run();
      const token = readCookie(request, COOKIE_NAME);
      await env.DB.prepare(`DELETE FROM sessions WHERE user_id = ? AND token != ?`).bind(user.id, token).run();
      return ok({ message: '密码已更新' });
    }
    if (path === 'logout' && method === 'POST') {
      const token = readCookie(request, COOKIE_NAME);
      if (token) await env.DB.prepare(`DELETE FROM sessions WHERE token = ?`).bind(token).run();
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'set-cookie': sessionCookie('', 0) },
      });
    }
    if (path === 'stats' && method === 'GET') return await statsFor(env, user);
    if (path === 'overview' && method === 'GET') {
      const [ann, logs, todos] = await Promise.all([
        env.DB.prepare(`SELECT a.*, u.name AS user_name FROM announcements a JOIN users u ON u.id = a.user_id ORDER BY a.pinned DESC, a.id DESC LIMIT 5`).all(),
        env.DB.prepare(`SELECT l.*, u.name AS user_name FROM daily_logs l JOIN users u ON u.id = l.user_id ORDER BY l.id DESC LIMIT 5`).all(),
        env.DB.prepare(`SELECT * FROM todos WHERE user_id = ? AND done = 0 ORDER BY due_date ASC, id DESC LIMIT 6`).bind(user.id).all(),
      ]);
      return ok({ announcements: ann.results, logs: isAdmin(user) ? logs.results : [], todos: todos.results });
    }

    // 运营看板：合伙人入驻漏斗 + 客户使用/订单漏斗 + 结算队列
    if (path === 'dashboard' && method === 'GET' && isAdmin(user)) {
      const month = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 7);
      const q = (sql, ...args) => env.DB.prepare(sql).bind(...args).first();
      const [
        totalPartners, newPartners, totalDevs, newDevs, monthApps, leaders, certified, firstOrder,
        totalCustomers, newCustomers, selfRegistered, pendingOrders, confirmedOrders, confirmedSum,
        commPending, commSettled, ledger, byLine, activePartners
      ] = await Promise.all([
        // 合伙人与开发者分开统计：和官网 /api/public/stats 同一口径（排除管理员、开发者不计入合伙人）
        q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role!='admin' AND role_type IN ('agent','leader') AND COALESCE(partner_type,'traffic')!='developer'`),
        q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role!='admin' AND role_type IN ('agent','leader') AND COALESCE(partner_type,'traffic')!='developer' AND created_at LIKE ?`, month + '%'),
        q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role!='admin' AND partner_type='developer'`),
        q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role!='admin' AND partner_type='developer' AND created_at LIKE ?`, month + '%'),
        q(`SELECT COUNT(*) n FROM applications WHERE created_at LIKE ?`, month + '%'),
        q(`SELECT COUNT(*) n FROM users WHERE status='active' AND role_type='leader'`),
        q(`SELECT COUNT(*) n FROM users WHERE status='active' AND certified_lines != ''`),
        q(`SELECT COUNT(DISTINCT source_agent_id) n FROM customers WHERE source_agent_id > 0 AND stage='已成交'`),
        q(`SELECT COUNT(*) n FROM customers`),
        q(`SELECT COUNT(*) n FROM customers WHERE report_date LIKE ?`, month + '%'),
        q(`SELECT COUNT(*) n FROM customers WHERE consent_at != ''`),
        q(`SELECT COUNT(*) n FROM customers WHERE order_status='pending'`),
        q(`SELECT COUNT(*) n FROM customers WHERE order_status='confirmed'`),
        q(`SELECT SUM(confirmed_amount) s FROM customers WHERE order_status='confirmed'`),
        q(`SELECT COUNT(*) n, SUM(amount) a, SUM(payable_amount) p FROM commissions WHERE status='待结算'`),
        q(`SELECT COUNT(*) n, SUM(amount) a, SUM(net_amount) net FROM commissions WHERE status='已结算'`),
        q(`SELECT * FROM statement_ledger ORDER BY month DESC LIMIT 1`),
        env.DB.prepare(`SELECT biz_line, COUNT(*) n FROM customers GROUP BY biz_line ORDER BY n DESC LIMIT 5`).all(),
        q(`SELECT COUNT(DISTINCT agent_id) n FROM commissions WHERE month = ?`, month),
      ]);
      const num = x => Number((x && x.n) || 0);
      return ok({
        month,
        developers: {
          total: num(totalDevs), new: num(newDevs),
        },
        partners: {
          total: num(totalPartners), new: num(newPartners), month_apps: num(monthApps),
          leaders: num(leaders), certified: num(certified), first_order: num(firstOrder),
          active: num(activePartners), conversion: num(totalPartners) ? Math.round(num(firstOrder) / num(totalPartners) * 1000) / 10 : 0,
        },
        customers: {
          total: num(totalCustomers), new: num(newCustomers), self_registered: num(selfRegistered),
          pending_orders: num(pendingOrders), confirmed_orders: num(confirmedOrders),
          confirmed_amount: Math.round(Number((confirmedSum && confirmedSum.s) || 0) * 100) / 100,
          by_line: (byLine && byLine.results) || [],
        },
        finance: {
          pending_count: num(commPending), pending_amount: Math.round(Number((commPending && commPending.a) || 0) * 100) / 100,
          pending_payable: Math.round(Number((commPending && commPending.p) || 0) * 100) / 100,
          settled_count: num(commSettled), settled_amount: Math.round(Number((commSettled && commSettled.a) || 0) * 100) / 100,
          settled_net: Math.round(Number((commSettled && commSettled.net) || 0) * 100) / 100,
          ledger: ledger || null,
        },
      });
    }

    // 成员（名单含手机/微信，仅管理员）
    if (path === 'members' && method === 'GET' && !isAdmin(user)) return fail('仅管理员可查看团队成员', 403);
    if (path === 'members' && method === 'GET') {
      const { results } = await env.DB.prepare(
        `SELECT u.id, u.username, u.name, u.role, u.title, u.phone, u.wechat, u.created_at, u.last_login, u.team_no,
                (SELECT COUNT(*) FROM account_ledger a WHERE a.owner_id = u.id) AS account_count,
                (SELECT COUNT(*) FROM customers c WHERE c.owner_id = u.id) AS customer_count,
                (SELECT COUNT(*) FROM daily_logs l WHERE l.user_id = u.id) AS log_count
           FROM users u WHERE u.status = 'active' ORDER BY u.role DESC, u.id ASC`
      ).all();
      return ok({ items: results });
    }
    if (path === 'members' && method === 'POST' && isAdmin(user)) {
      return await createMember(env, await request.json());
    }
    if (seg[0] === 'members' && seg[2] === 'reset' && method === 'POST' && isAdmin(user)) {
      const id = Number(seg[1]);
      const target = await env.DB.prepare(`SELECT * FROM users WHERE id = ?`).bind(id).first();
      if (!target) return fail('成员不存在', 404);
      const password = genPassword(8);
      const salt = randHex(16);
      const hash = await hashPassword(password, salt);
      await env.DB.prepare(`UPDATE users SET pass_hash = ?, pass_salt = ? WHERE id = ?`).bind(hash, salt, id).run();
      await env.DB.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(id).run();
      return ok({ username: target.username, password });
    }

    // 邀请码：管理员发总码；推广成员可生成自己前缀的子码（如 CY001-K3），邀来的人自动归属其名下
    if (path === 'invites' && method === 'GET') {
      if (isAdmin(user)) {
        const { results } = await env.DB.prepare(`SELECT * FROM invites ORDER BY active DESC, created_at DESC LIMIT 50`).all();
        return ok({ items: results });
      }
      const { results } = await env.DB.prepare(`SELECT * FROM invites WHERE owner_id = ? ORDER BY created_at DESC LIMIT 20`).bind(user.id).all();
      return ok({ items: results, scope: 'self' });
    }
    if (path === 'invites' && method === 'POST') {
      const b = await request.json().catch(() => ({}));
      let code = '';
      let ownerId = 0;

      // ===== 一人一码 =====
      // 裂变要能对上账：每个人固定一个专属码（CY + 团队编号，如 CY001、CY001-03），
      // 谁用这个码注册，人就挂在码主名下，码主裂变了几个人可以精确统计。
      // 之前每次点「生成」都新建一把随机码，同一个人手里一堆码，事后分不清来源。
      const personalCode = async (u) => {
        const tn = String(u.team_no || '').trim();
        if (tn) return ('CY' + tn).toUpperCase();                       // 001 → CY001，001-03 → CY001-03
        if (u.channel_code) return String(u.channel_code).toUpperCase();
        // 管理员没有团队号，用 CY+id+C（C=公司）：避免和合伙人团队号 001/009 撞车
        return ('CY' + String(u.id).padStart(3, '0') + '-C').toUpperCase(); // → CY009-C
      };

      ownerId = Number(user.id);
      let want = await personalCode(user);
      // 专属码被占（老数据同名）时只在末尾加随机两位，不影响归属
      for (let i = 0; i < 6; i++) {
        const ex = await env.DB.prepare(`SELECT code, owner_id FROM invites WHERE code = ?`).bind(want).first();
        if (!ex) { code = want; break; }
        if (Number(ex.owner_id) === Number(user.id)) return ok({ code: want, owner_id: user.id, reused: true }); // 已经是自己的专属码，直接复用
        want = await personalCode(user) + '-' + randHex(2).toUpperCase();
      }
      if (!code) return fail('邀请码生成失败，请重试');
      // 子码继承主人的合伙人类型；管理员发总码默认流量型，可显式传 partner_type
      const invType = isAdmin(user)
        ? (['traffic', 'industry', 'resource', 'developer'].includes(clean(b.partner_type, 16)) ? clean(b.partner_type, 16) : 'traffic')
        : (['traffic', 'industry', 'resource', 'developer'].includes(user.partner_type) ? user.partner_type : 'traffic');
      await env.DB.prepare(`INSERT INTO invites (code, note, owner_id, partner_type) VALUES (?, ?, ?, ?)`)
        .bind(code, clean(b.note, 64) || (user.name + ' 的专属邀请码（一人一码）'), ownerId, invType).run();
      return ok({ code, owner_id: ownerId });
    }
    if (seg[0] === 'invites' && seg.length === 2 && method === 'DELETE') {
      if (isAdmin(user)) {
        await env.DB.prepare(`DELETE FROM invites WHERE code = ?`).bind(seg[1]).run();
        return ok();
      }
      const r = await env.DB.prepare(`DELETE FROM invites WHERE code = ? AND owner_id = ?`).bind(seg[1], user.id).run();
      if (!r.meta.changes) return fail('只能删除自己生成的邀请码', 403);
      return ok();
    }
    // 招募申请（含开发者入驻）：管理员查看姓名/手机/类型/技能作品/已生成的码
    if (path === 'applications' && method === 'GET' && isAdmin(user)) {
      const { results } = await env.DB.prepare(`SELECT * FROM applications ORDER BY id DESC LIMIT 100`).all();
      return ok({ items: results });
    }

    // 工作日志
    if (path === 'logs' && method === 'GET') return await listLogs(env, user);
    if (path === 'logs' && method === 'POST') {
      const b = await request.json();
      const content = clean(b.content, 8000);
      if (!content) return fail('日志内容不能为空');
      const date = clean(b.log_date, 10) || new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
      const r = await env.DB.prepare(
        `INSERT INTO daily_logs (user_id, log_date, done, plan, issue, content) VALUES (?, ?, ?, ?, ?, ?)`
      )
        .bind(user.id, date, clean(b.done, 4000), clean(b.plan, 4000), clean(b.issue, 2000), content)
        .run();
      return ok({ id: r.meta.last_row_id });
    }

    // 账号台账
    if (path === 'accounts' && method === 'GET') { if (!isAdmin(user)) return fail('运营台账仅管理员可见', 403); return await listAccounts(env); }
    if (path === 'accounts' && method === 'POST') { if (!isAdmin(user)) return fail('运营台账仅管理员可维护', 403);
      const b = await request.json();
      if (!clean(b.platform, 32) || !clean(b.account_name, 64)) return fail('平台和账号名必填');
      const r = await env.DB.prepare(
        `INSERT INTO account_ledger (owner_id, platform, account_name, url, category, status, fans, note)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(user.id, clean(b.platform, 32), clean(b.account_name, 64), clean(b.url, 300), clean(b.category, 16) || '社媒', clean(b.status, 16) || '运营中', clean(b.fans, 32), clean(b.note, 1000))
        .run();
      return ok({ id: r.meta.last_row_id });
    }

    // 客户
    if (path === 'customers' && method === 'GET') return await listCustomers(env, user);
    if (path === 'customers' && method === 'POST') {
      const b = await request.json();
      if (!clean(b.name, 64)) return fail('客户名称必填');
      const today = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
      // 滚动保护：归属跟着订单走。首次报备起 30 天，之后每次客户成交/续费自动顺延 30 天——
      // 客户一直消费就一直算报备人的；彻底沉默 30 天才回公海。不是"固定30天一刀切"。
      const protectedUntil = new Date(Date.now() + 8 * 3600 * 1000 + 30 * 86400 * 1000).toISOString().slice(0, 10);
      // v8：只有管理员能替他人报备；推广员一律记在自己名下，防止“借名报备”
      // 管理员不选合伙人 = 公司直属，source_agent_id 记 0，避免把公司单算成管理员个人业绩
      const sourceAgent = isAdmin(user) ? (Number(b.source_agent_id) || 0) : Number(user.id);
      if (sourceAgent) {
        const ag = await env.DB.prepare(`SELECT id, role, status FROM users WHERE id = ?`).bind(sourceAgent).first();
        if (!ag || ag.status !== 'active' || ag.role === 'admin') return fail('报备合伙人无效：请选择有效合伙人，或留空按公司直属报备');
      }
      const ownerId = sourceAgent || Number(user.id);
      const chCode = clean(b.channel_code, 32) || user.channel_code || '';
      const bizLine = clean(b.biz_line, 32) || '算力';
      const ALLOWED_LINES = ['算力', '海外模型', '海外模型走量', '裸金属', '训力券', '服务器售卖', '建站服务', 'OPC招商', '公寓出租'];
      if (!ALLOWED_LINES.includes(bizLine)) return fail('业务线无效');
      // v8：建站/OPC/公寓是高毛利线，必须认证后才能报备；算力等标准线不设门槛
      const HIGH_MARGIN_LINES = ['建站服务', 'OPC招商', '公寓出租'];
      if (!isAdmin(user) && HIGH_MARGIN_LINES.includes(bizLine)) {
        const cert = String(user.certified_lines || '').split(',').map(s => s.trim()).filter(Boolean);
        if (!cert.includes(bizLine)) return fail('该业务线需先通过认证：' + bizLine + '。请联系你的合伙人安排产品考核与一单陪跑。', 403);
      }
      // 归属冲突检查：同手机号/公司已被他人报备且在保护期内 → 拒绝，以首次报备为准
      const phone = clean(b.phone, 32);
      if (phone) {
        // 防伪装：客户手机号不能是内部成员（推广员）预留的手机号，防止自己报自己套佣金
        const dupAgent = await env.DB.prepare(`SELECT id, name FROM users WHERE phone = ? LIMIT 1`).bind(phone).first();
        if (dupAgent && !isAdmin(user))
          return fail('该手机号是内部成员预留号，不能作为客户报备（防套佣审核）', 409);
        const dup = await env.DB.prepare(
          `SELECT id, name, source_agent_id, protected_until FROM customers
            WHERE phone = ? ORDER BY id ASC LIMIT 1`
        ).bind(phone).first();
        if (dup) {
          const who = Number(dup.source_agent_id) === sourceAgent ? '你' : '其他合伙人';
          const extra = isAdmin(user) ? '；如确需变更，请在客户详情里用「转移归属」并填写原因' : '；如需申诉，联系管理员';
          return json({
            ok: false,
            error: '该手机号已有客户档案（归属：' + who + '，保护至 ' + (dup.protected_until || '—') + '），不能重复建档，也不能靠换码抢客' + extra,
            existing_id: dup.id,
          }, 409);
        }
      }
      const r = await env.DB.prepare(
        `INSERT INTO customers (owner_id, name, company, contact, phone, wechat, industry, city, use_case, address,
           invoice_title, tax_no, stage, amount, note, source_agent_id, report_date, channel_code, biz_line, protected_until,
           order_agent_id, phone_verified)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`
      )
        .bind(ownerId, clean(b.name, 64), clean(b.company, 64), clean(b.contact, 32), phone, clean(b.wechat, 64),
          clean(b.industry, 32), clean(b.city, 32), clean(b.use_case, 300), clean(b.address, 200),
          clean(b.invoice_title, 120), clean(b.tax_no, 64), clean(b.stage, 16) || '线索', clean(b.amount, 32),
          clean(b.note, 2000), sourceAgent, today, chCode, bizLine, protectedUntil)
        .run();
      await logEvent(env, 'lead_created', user.id, 'customer', r.meta.last_row_id, 0, 'provisional', '',
        bizLine + ' · ' + (clean(b.stage, 16) || '线索'));
      await notifyAdmins(env, user.id, 'customer', '新客户报备：' + clean(b.name, 64), (clean(b.company, 64) || '') + ' · ' + bizLine + ' · ' + (clean(b.stage, 16) || '线索'), '/console?tab=customers');
      return ok({ id: r.meta.last_row_id });
    }

    // v8.1 客户业绩时间线：谁报备、阶段怎么变、订单何时绑定
    if (seg[0] === 'customers' && seg[2] === 'events' && method === 'GET') {
      const id = Number(seg[1]);
      const row = await env.DB.prepare(`SELECT * FROM customers WHERE id = ?`).bind(id).first();
      if (!row) return fail('客户不存在', 404);
      if (!canManageCustomer(user, row)) return fail('无权查看', 403);
      const { results } = await env.DB.prepare(
        `SELECT e.*, u.name AS actor_name FROM events e LEFT JOIN users u ON u.id = e.actor_id
          WHERE e.ref_type = 'customer' AND e.ref_id = ? ORDER BY e.id ASC`
      ).bind(id).all();
      return ok({ items: results });
    }

    // v8.1 绑定共绩订单：订单号+金额+凭证，先把“过程”落下来，正式佣金仍以结算单核账
    if (seg[0] === 'customers' && seg[2] === 'bind-order' && method === 'POST') {
      const id = Number(seg[1]);
      const row = await env.DB.prepare(`SELECT * FROM customers WHERE id = ?`).bind(id).first();
      if (!row) return fail('客户不存在', 404);
      if (!canManageCustomer(user, row)) return fail('无权操作', 403);
      if (row.stage !== '已成交') return fail('请先把客户阶段改为“已成交”，再绑定订单');
      const b = await request.json();
      const orderId = clean(b.order_id, 64);
      const amount = Number(String(b.amount || '').replace(/[^0-9.]/g, '')) || 0;
      const month = /^\d{4}-\d{2}$/.test(clean(b.month, 7)) ? clean(b.month, 7) : new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 7);
      const agentId = Number(row.source_agent_id) || 0; // 下单时的归属快照：之后转客户，不改这一单的业绩
      if (!orderId) return fail('请填写共绩订单号');
      if (!amount) return fail('请填写订单金额');
      const dup = await env.DB.prepare(`SELECT id, customer_id FROM customer_orders WHERE order_id = ? LIMIT 1`).bind(orderId).first();
      if (dup && Number(dup.customer_id) !== id) return fail('该订单号已绑定到其他客户，请核对', 409);
      const dupLegacy = await env.DB.prepare(`SELECT id FROM customers WHERE upstream_order_id = ? AND id != ?`).bind(orderId, id).first();
      if (dupLegacy) return fail('该订单号已绑定到其他客户，请核对', 409);
      if (dup) {
        await env.DB.prepare(
          `UPDATE customer_orders SET month=?, amount=?, biz_line=?, agent_id=?, status='pending', proof=?, note=?, updated_at=datetime('now') WHERE id=?`
        ).bind(month, amount, row.biz_line || '算力', agentId, clean(b.proof, 500), clean(b.note, 200), dup.id).run();
      } else {
        await env.DB.prepare(
          `INSERT INTO customer_orders(customer_id, order_id, month, amount, biz_line, agent_id, status, proof, note, created_by)
           VALUES(?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`
        ).bind(id, orderId, month, amount, row.biz_line || '算力', agentId, clean(b.proof, 500), clean(b.note, 200), user.id).run();
      }
      await env.DB.prepare(
        `UPDATE customers SET upstream_order_id = ?, confirmed_amount = ?, proof_url = ?, order_status = 'pending',
           order_agent_id = ?, last_order_at = datetime('now'), protected_until = date('now', '+30 day'),
           updated_at = datetime('now') WHERE id = ?`
      ).bind(orderId, amount, clean(b.proof, 500), agentId, id).run();
      await logEvent(env, 'order_bound', user.id, 'customer', id, amount, 'pending', clean(b.proof, 500),
        '订单号 ' + orderId + ' · ' + month + (clean(b.note, 200) ? ' · ' + clean(b.note, 200) : ''));
      await notifyAdmins(env, user.id, 'order', '订单绑定待核：' + (row.name || ''), orderId + ' · ¥' + amount + ' · ' + (row.biz_line || '算力'), '/console?tab=customers');
      return ok({ order_id: orderId, amount, month, agent_id: agentId });
    }

    // v8.2 管理员核验订单：确认 / 驳回（客户自助绑定或合伙人代绑后走这一步）
    if (seg[0] === 'customers' && seg[2] === 'confirm-order' && method === 'POST' && isAdmin(user)) {
      const id = Number(seg[1]);
      const row = await env.DB.prepare(`SELECT * FROM customers WHERE id = ?`).bind(id).first();
      if (!row) return fail('客户不存在', 404);
      const b = await request.json();
      const status = b.status === 'rejected' ? 'rejected' : 'confirmed';
      const note = clean(b.note, 200);
      const orderId = clean(b.order_id, 64) || row.upstream_order_id || '';
      if (status === 'confirmed' && !orderId) return fail('请先绑定共绩订单号，再确认订单');
      // 防冒用手机号：没核验归属前，不允许确认订单算业绩
      if (status === 'confirmed' && !Number(row.phone_verified || 0)) {
        return fail('该客户手机号尚未核验。请先点「核验手机号」，确认是客户本人/本企业授权后再确认订单', 409);
      }
      let order = orderId
        ? await env.DB.prepare(`SELECT * FROM customer_orders WHERE order_id = ? AND customer_id = ? LIMIT 1`).bind(orderId, id).first()
        : null;
      if (!order && orderId) {
        const other = await env.DB.prepare(`SELECT id, customer_id FROM customer_orders WHERE order_id = ? AND customer_id != ? LIMIT 1`).bind(orderId, id).first();
        if (other) return fail('该订单号属于其他客户，不能确认到当前客户', 409);
      }
      if (!order && orderId) {
        const r = await env.DB.prepare(
          `INSERT OR IGNORE INTO customer_orders(customer_id, order_id, month, amount, biz_line, agent_id, status, proof, note, created_by)
           VALUES(?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`
        ).bind(id, orderId, (row.report_date || '').slice(0, 7) || new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 7),
          Number(row.confirmed_amount || 0), row.biz_line || '算力', Number(row.order_agent_id || row.source_agent_id) || 0,
          row.proof_url || '', '', user.id).run();
        order = await env.DB.prepare(`SELECT * FROM customer_orders WHERE order_id = ? LIMIT 1`).bind(orderId).first();
      }
      const orderAgentId = Number((order && order.agent_id) || row.order_agent_id || row.source_agent_id || 0);
      if (status === 'confirmed' && (!order || Number(order.amount || 0) <= 0)) {
        return fail('订单金额必须大于 0，请先补全订单再确认');
      }
      if (status === 'confirmed') {
        if (order) await env.DB.prepare(`UPDATE customer_orders SET status='confirmed', confirmed_at=datetime('now'), updated_at=datetime('now') WHERE id=?`).bind(order.id).run();
        await env.DB.prepare(
          `UPDATE customers SET order_status = 'confirmed', stage = '已成交', order_agent_id = ?, last_order_at = datetime('now'),
             protected_until = date('now', '+30 day'), updated_at = datetime('now') WHERE id = ?`
        ).bind(orderAgentId, id).run();
      } else {
        if (order) await env.DB.prepare(`UPDATE customer_orders SET status='rejected', updated_at=datetime('now') WHERE id=?`).bind(order.id).run();
        await env.DB.prepare(`UPDATE customers SET order_status = 'rejected', updated_at = datetime('now') WHERE id = ?`).bind(id).run();
      }
      if (status === 'confirmed' && orderAgentId > 0) {
        const first = await env.DB.prepare(`SELECT COUNT(*) n FROM customer_orders WHERE agent_id = ? AND status='confirmed' AND amount >= 500`).bind(orderAgentId).first();
        if (Number((first && first.n) || 0) === 1) {
          await maybeTeachingBonus(env, orderAgentId, order);
        }
      }
      if (status === 'rejected' && orderAgentId > 0) {
        await env.DB.prepare(
          `DELETE FROM commissions WHERE biz_line='带教奖' AND status='待结算' AND note LIKE ?`
        ).bind('%新势力#' + orderAgentId + ' %').run();
      }
      await logEvent(env, status === 'confirmed' ? 'order_confirmed' : 'order_rejected', user.id, 'customer', id,
        Number((order && order.amount) || row.confirmed_amount || 0), status === 'confirmed' ? 'confirmed' : 'rejected', '',
        note || (status === 'confirmed' ? '管理员确认订单 · 归属快照 #' + orderAgentId : '管理员驳回订单'));
      if (orderAgentId > 0) {
        await notify(env, orderAgentId, 'order',
          status === 'confirmed' ? '订单已确认：' + (row.name || '') : '订单被驳回：' + (row.name || ''),
          (orderId || '') + ' · ¥' + Number((order && order.amount) || row.confirmed_amount || 0) + (note ? ' · ' + note : ''),
          '/console?tab=customers');
      }
      await audit(env, user, status === 'confirmed' ? 'order_confirm' : 'order_reject', '客户#' + id + ' 订单 ' + orderId + ' 归属#' + orderAgentId, request);
      return ok({ status, order_id: orderId, agent_id: orderAgentId });
    }

    // 客户详情：负责人/来源合伙人/管理员可看；带月度订单历史
    if (seg[0] === 'customers' && seg.length === 2 && method === 'GET') {
      const id = Number(seg[1]);
      const row = await env.DB.prepare(`SELECT c.*, u.name AS owner_name, sa.name AS source_agent_name FROM customers c LEFT JOIN users u ON u.id=c.owner_id LEFT JOIN users sa ON sa.id=c.source_agent_id WHERE c.id = ?`).bind(id).first();
      if (!row) return fail('客户不存在', 404);
      if (!canManageCustomer(user, row)) return fail('无权查看', 403);
      const { results: orders } = await env.DB.prepare(
        `SELECT o.*, u.name AS agent_name FROM customer_orders o
           LEFT JOIN users u ON u.id = o.agent_id
          WHERE o.customer_id = ? ORDER BY o.id DESC LIMIT 60`
      ).bind(id).all();
      return ok({ item: row, orders });
    }

    // 手机号核验：防“拿别人手机号报备套佣”。电话/微信/共绩订单三选一，留痕。
    if (seg[0] === 'customers' && seg[2] === 'verify' && method === 'POST') {
      const id = Number(seg[1]);
      const row = await env.DB.prepare(`SELECT * FROM customers WHERE id = ?`).bind(id).first();
      if (!row) return fail('客户不存在', 404);
      if (!canManageCustomer(user, row)) return fail('无权操作', 403);
      const b = await request.json();
      const method = clean(b.method, 32) || '电话核实';
      const note = clean(b.note, 300);
      await env.DB.prepare(
        `UPDATE customers SET phone_verified = 1, verify_note = ?, verified_at = datetime('now'), verified_by = ?, updated_at = datetime('now') WHERE id = ?`
      ).bind(method + (note ? ' · ' + note : ''), user.id, id).run();
      await logEvent(env, 'phone_verified', user.id, 'customer', id, 0, 'confirmed', '',
        '手机号核验：' + method + (note ? ' · ' + note : ''));
      await notifyAdmins(env, user.id, 'customer', '客户手机号已核验：' + (row.name || ''), (row.phone || '') + ' · ' + method + ' · 操作人 ' + user.name, '/console?tab=customers');
      await audit(env, user, 'customer_verify', '客户#' + id + ' ' + method, request);
      return ok({ verified: true });
    }

    // 归属转移：只有管理员能做，必须二次输入管理员密码 + 原因；历史已确认订单不追溯
    if (seg[0] === 'customers' && seg[2] === 'transfer' && method === 'POST' && isAdmin(user)) {
      const id = Number(seg[1]);
      const row = await env.DB.prepare(`SELECT * FROM customers WHERE id = ?`).bind(id).first();
      if (!row) return fail('客户不存在', 404);
      const b = await request.json();
      const toId = Number(b.to_agent_id) || 0;
      const reason = clean(b.reason, 300);
      const force = b.force === true;
      if (!toId) return fail('请选择接手合伙人');
      if (reason.length < 4) return fail('请填写转移原因（至少 4 个字）');
      if (!(await checkAdminPassword(env, user, b.admin_password))) return fail('管理员密码不正确', 403);
      const taker = await env.DB.prepare(`SELECT id, name, role, role_type FROM users WHERE id = ? AND status='active'`).bind(toId).first();
      if (!taker) return fail('接手人不存在或已停用', 404);
      if (taker.role === 'admin') return fail('不能把客户转给管理员账号，请选择合伙人', 400);
      const today = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
      if (row.protected_until > today && !force) {
        return fail('客户仍在归属保护期（至 ' + row.protected_until + '）。确需转移，请勾选“保护期内强制转移”并写明原因', 409);
      }
      if (force && reason.length < 8) return fail('保护期内强制转移，原因至少 8 个字', 400);
      const oldId = Number(row.source_agent_id) || 0;
      if (oldId === toId) return fail('客户已经归属该合伙人');
      await env.DB.prepare(
        `UPDATE customers SET source_agent_id = ?, owner_id = ?, protected_until = date('now','+30 day'),
           order_agent_id = CASE WHEN order_status='confirmed' THEN COALESCE(NULLIF(order_agent_id,0), source_agent_id) ELSE 0 END,
           attribution_note = ?, updated_at = datetime('now') WHERE id = ?`
      ).bind(toId, toId, reason, id).run();
      await logEvent(env, 'owner_changed', user.id, 'customer', id, 0, 'confirmed', '',
        '归属 #' + oldId + ' → #' + toId + ' · ' + reason);
      await notify(env, toId, 'customer', '客户转入：' + (row.name || ''), (row.phone || '') + ' · ' + reason, '/console?tab=customers');
      if (oldId > 0) await notify(env, oldId, 'customer', '客户转出：' + (row.name || ''), '已转给 ' + taker.name + ' · ' + reason + '；历史已确认订单佣金不追溯', '/console?tab=customers');
      await audit(env, user, 'customer_transfer', '客户#' + id + ' #' + oldId + ' → #' + toId + ' · ' + reason, request);
      return ok({ from: oldId, to: toId, protected_until: '90天后' });
    }

    // v8.1 业绩动态：合伙人看自己/团队客户的最近事件
    if (path === 'events' && method === 'GET') {
      const limit = Math.min(Number(url.searchParams.get('limit')) || 30, 100);
      let where = `e.ref_type = 'customer'`;
      let args = [];
      if (!isAdmin(user)) {
        if (user.role_type === 'leader') {
          where += ` AND (c.source_agent_id = ? OR c.source_agent_id IN (SELECT id FROM users WHERE parent_id = ?))`;
          args = [user.id, user.id];
        } else {
          where += ` AND c.source_agent_id = ?`;
          args = [user.id];
        }
      }
      const { results } = await env.DB.prepare(
        `SELECT e.*, c.name AS customer_name, c.biz_line, c.stage, u.name AS actor_name, sa.name AS agent_name
           FROM events e JOIN customers c ON c.id = e.ref_id
           LEFT JOIN users u ON u.id = e.actor_id
           LEFT JOIN users sa ON sa.id = c.source_agent_id
          WHERE ${where} ORDER BY e.id DESC LIMIT ?`
      ).bind(...args, limit).all();
      return ok({ items: results });
    }

    // 通用：单条 id 操作
    if (seg.length === 2 && ['logs', 'accounts', 'customers', 'todos', 'files'].includes(seg[0])) {
      const table = { logs: 'daily_logs', accounts: 'account_ledger', customers: 'customers', todos: 'todos', files: 'files' }[seg[0]];
      const id = Number(seg[1]);
      if (!Number.isFinite(id)) return fail('参数错误');
      const ownerCol = seg[0] === 'accounts' || seg[0] === 'customers' ? 'owner_id' : 'user_id';
      const row = await env.DB.prepare(`SELECT * FROM ${table} WHERE id = ?`).bind(id).first();
      if (!row) return fail('记录不存在', 404);
      const allowed = seg[0] === 'customers' ? canManageCustomer(user, row) : canEdit(user, row[ownerCol]);
      if (!allowed) return fail('无权操作', 403);

      if (method === 'GET') return ok({ item: row });

      if (method === 'PUT') {
        const b = await request.json();
        const sets = [];
        const vals = [];
        const fields = {
          logs: { log_date: 10, done: 4000, plan: 4000, issue: 2000, content: 8000 },
          accounts: { platform: 32, account_name: 64, url: 300, category: 16, status: 16, fans: 32, note: 1000 },
          customers: { name: 64, company: 64, contact: 32, phone: 32, wechat: 64, industry: 32, city: 32, use_case: 300, address: 200, invoice_title: 120, tax_no: 64, stage: 16, amount: 32, note: 2000, biz_line: 32, channel_code: 32 },
          todos: { title: 120, detail: 2000, due_date: 10, priority: 8 },
          files: { title: 120, url: 2000, note: 1000 },
        }[seg[0]];
        for (const [k, max] of Object.entries(fields)) {
          if (b[k] !== undefined) {
            sets.push(`${k} = ?`);
            vals.push(clean(b[k], max));
          }
        }
        // 归属变更不走普通编辑，防止绕过保护期/审计；统一走 customers/:id/transfer
        if (seg[0] === 'todos' && b.done !== undefined) {
          sets.push('done = ?');
          vals.push(boolInt(b.done));
          sets.push('done_at = ?');
          vals.push(b.done ? new Date().toISOString() : null);
        }
        if (seg[0] !== 'todos' && seg[0] !== 'files') {
          sets.push('updated_at = datetime(\'now\')');
        }
        // 滚动保护：客户状态改成"已成交"= 有真实消费/续费 → 归属窗口自动顺延 30 天
        if (seg[0] === 'customers' && b.stage !== undefined && b.stage === '已成交' && row.stage !== '已成交') {
          sets.push(`protected_until = date('now', '+30 day')`);
          // 成交时锁定这一单的归属；之后转移客户，不改已成交这一单的佣金归属
          sets.push(`order_agent_id = COALESCE(NULLIF(order_agent_id,0), source_agent_id)`);
          sets.push(`last_order_at = datetime('now')`);
          // 推荐奖即时反馈：新势力首单成交 → 通知合伙人（30 元推荐奖按此发，防拉人头只算注册不算成果）
          try {
            const ag = await env.DB.prepare(`SELECT id, name, parent_id FROM users WHERE id = ?`).bind(Number(row.source_agent_id) || 0).first();
            if (ag && Number(ag.parent_id) > 0) {
              const prior = await env.DB.prepare(`SELECT COUNT(*) AS n FROM customers WHERE source_agent_id = ? AND stage = '已成交' AND id != ?`)
                .bind(Number(row.source_agent_id), id).first();
              const isFirst = !prior || Number(prior.n) === 0;
              await notify(env, Number(ag.parent_id), 'invite',
                (isFirst ? '🎉 新势力首单！' : '新势力出单：') + ag.name + ' · ' + (row.name || ''),
                (isFirst ? ag.name + ' 拿下第一单（' + (row.name || '') + '，' + (row.biz_line || '算力') + '）。按规则你拿推荐奖 30 元——记得在群里带上他。' : ag.name + ' 又成交一单（' + (row.name || '') + '），团队流水 +1。'),
                '/console?tab=sales');
            }
          } catch (e) { /* 通知失败不影响成交 */ }
        }
        if (!sets.length) return fail('没有要更新的字段');
        vals.push(id);
        await env.DB.prepare(`UPDATE ${table} SET ${sets.join(', ')} WHERE id = ?`).bind(...vals).run();
        // v8.1：阶段变化写事件，合伙人能在时间线上看到“从线索到成交”
        if (seg[0] === 'customers' && b.stage !== undefined && b.stage !== row.stage) {
          await logEvent(env, 'stage_changed', user.id, 'customer', id, 0, 'provisional', '',
            (row.stage || '') + ' → ' + clean(b.stage, 16));
          if (b.stage === '已成交') {
            const dealAmount = Number(String(row.amount || '').replace(/[^0-9.]/g, '')) || 0;
            await logEvent(env, 'deal_closed', user.id, 'customer', id, dealAmount, 'provisional', '', row.biz_line || '算力');
          }
        }
        return ok();
      }

      if (method === 'DELETE') {
        if (seg[0] === 'files') await env.DB.prepare(`DELETE FROM file_blobs WHERE file_id = ?`).bind(id).run();
        if (seg[0] === 'customers') await env.DB.prepare(`DELETE FROM customer_notes WHERE customer_id = ?`).bind(id).run();
        await env.DB.prepare(`DELETE FROM ${table} WHERE id = ?`).bind(id).run();
        return ok();
      }
    }

    // 客户备注
    if (seg[0] === 'customers' && seg[2] === 'notes' && method === 'GET') {
      const cid = Number(seg[1]);
      const c = await env.DB.prepare(`SELECT * FROM customers WHERE id = ?`).bind(cid).first();
      if (!c) return fail('客户不存在', 404);
      if (!canManageCustomer(user, c)) return fail('无权查看', 403);
      const { results } = await env.DB.prepare(
        `SELECT n.*, u.name AS user_name FROM customer_notes n JOIN users u ON u.id = n.user_id WHERE n.customer_id = ? ORDER BY n.id DESC`
      )
        .bind(cid)
        .all();
      return ok({ items: results });
    }
    if (seg[0] === 'customers' && seg[2] === 'notes' && method === 'POST') {
      const cid = Number(seg[1]);
      const c = await env.DB.prepare(`SELECT * FROM customers WHERE id = ?`).bind(cid).first();
      if (!c) return fail('客户不存在', 404);
      if (!canManageCustomer(user, c)) return fail('无权操作', 403);
      const b = await request.json();
      if (!clean(b.content, 2000)) return fail('内容不能为空');
      await env.DB.prepare(`INSERT INTO customer_notes (customer_id, user_id, content) VALUES (?, ?, ?)`)
        .bind(cid, user.id, clean(b.content, 2000))
        .run();
      await env.DB.prepare(`UPDATE customers SET updated_at = datetime('now') WHERE id = ?`).bind(cid).run();
      return ok();
    }

    // 待办
    if (path === 'todos' && method === 'GET') {
      const all = url.searchParams.get('all') === '1' && isAdmin(user);
      const { results } = all
        ? await env.DB.prepare(
            `SELECT t.*, u.name AS owner_name FROM todos t JOIN users u ON u.id = t.user_id ORDER BY t.done ASC, t.due_date ASC LIMIT 300`
          ).all()
        : await env.DB.prepare(`SELECT * FROM todos WHERE user_id = ? ORDER BY done ASC, due_date ASC LIMIT 300`).bind(user.id).all();
      return ok({ items: results });
    }
    if (path === 'todos' && method === 'POST') {
      const b = await request.json();
      if (!clean(b.title, 120)) return fail('标题不能为空');
      const r = await env.DB.prepare(`INSERT INTO todos (user_id, title, detail, due_date, priority) VALUES (?, ?, ?, ?, ?)`)
        .bind(user.id, clean(b.title, 120), clean(b.detail, 2000), clean(b.due_date, 10), clean(b.priority, 8) || '普通')
        .run();
      return ok({ id: r.meta.last_row_id });
    }

    // 公告
    if (path === 'announcements' && method === 'GET') {
      const { results } = await env.DB.prepare(
        `SELECT a.*, u.name AS user_name FROM announcements a JOIN users u ON u.id = a.user_id ORDER BY a.pinned DESC, a.id DESC LIMIT 100`
      ).all();
      return ok({ items: results });
    }
    if (path === 'announcements' && method === 'POST') {
      if (!isAdmin(user)) return fail('仅管理员可发公告', 403);
      const b = await request.json();
      if (!clean(b.title, 120) || !clean(b.content, 5000)) return fail('标题和内容必填');
      await env.DB.prepare(`INSERT INTO announcements (user_id, title, content, pinned) VALUES (?, ?, ?, ?)`)
        .bind(user.id, clean(b.title, 120), clean(b.content, 5000), boolInt(b.pinned))
        .run();
      const { results: allUsers } = await env.DB.prepare(`SELECT id FROM users WHERE status = 'active'`).all();
      await Promise.all(allUsers.filter(u => u.id !== user.id).map(u =>
        notify(env, u.id, 'announcement', clean(b.title, 120), clean(b.content, 120), '/console?tab=news')
      ));
      return ok();
    }
    if (seg[0] === 'announcements' && seg.length === 2 && method === 'DELETE') {
      if (!isAdmin(user)) return fail('仅管理员可删除', 403);
      await env.DB.prepare(`DELETE FROM announcements WHERE id = ?`).bind(Number(seg[1])).run();
      return ok();
    }

    // 评论（协作）
    if (path === 'comments' && method === 'GET') {
      const t = url.searchParams.get('type');
      const id = Number(url.searchParams.get('id'));
      if (!t || !id) return fail('参数缺失');
      const { results } = await env.DB.prepare(
        `SELECT c.*, u.name AS user_name FROM comments c JOIN users u ON u.id = c.user_id
          WHERE c.target_type = ? AND c.target_id = ? ORDER BY c.id ASC`
      )
        .bind(t, id)
        .all();
      return ok({ items: results });
    }
    if (path === 'comments' && method === 'POST') {
      const b = await request.json();
      const t = clean(b.type, 16);
      const id = Number(b.id);
      if (!t || !id || !clean(b.content, 1000)) return fail('参数缺失');
      await env.DB.prepare(`INSERT INTO comments (target_type, target_id, user_id, content) VALUES (?, ?, ?, ?)`)
        .bind(t, id, user.id, clean(b.content, 1000))
        .run();
      return ok();
    }

    // 资料 / 附件
    if (path === 'files' && method === 'GET') {
      // 密级：public 全员可见（报价单/物料等），internal 仅管理员（合同/结算/成本）
      const boss = isAdmin(user);
      const { results } = await env.DB.prepare(
        `SELECT f.*, u.name AS user_name FROM files f JOIN users u ON u.id = f.user_id${boss ? '' : ` WHERE f.visibility = 'public'`} ORDER BY f.id DESC LIMIT 300`
      ).all();
      return ok({ items: results, scope: boss ? 'all' : 'public' });
    }
    if (path === 'files' && method === 'POST') {
      if (!isAdmin(user)) return fail('共享资料仅管理员可上传', 403);
      const b = await request.json();
      const vis = b.visibility === 'internal' ? 'internal' : 'public';
      const title = clean(b.title, 120) || '未命名';
      let kind = 'link';
      let fileId = 0;
      if (typeof b.dataUrl === 'string' && b.dataUrl.startsWith('data:')) {
        const m = b.dataUrl.match(/^data:([^;]+);base64,(.+)$/s);
        if (!m) return fail('图片格式不支持');
        const mime = m[1];
        if (!/^image\//.test(mime)) return fail('目前支持图片上传（其他文件请用链接）');
        const bin = atob(m[2]);
        if (bin.length > MAX_IMG) return fail('图片超过 900KB，请压缩后再传');
        kind = 'image';
        const res = await env.DB.prepare(`INSERT INTO files (user_id, title, kind, url, note, visibility) VALUES (?, ?, ?, '', ?, ?)`)
          .bind(user.id, title, kind, clean(b.note, 1000), vis)
          .run();
        fileId = res.meta.last_row_id;
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        await env.DB.prepare(`INSERT INTO file_blobs (file_id, mime, data) VALUES (?, ?, ?)`)
          .bind(fileId, mime, bytes.buffer)
          .run();
        await env.DB.prepare(`UPDATE files SET url = ? WHERE id = ?`).bind(`/api/files/${fileId}/raw`, fileId).run();
        return ok({ id: fileId });
      }
      if (!clean(b.url, 2000)) return fail('请填写链接或上传图片');
      const res = await env.DB.prepare(`INSERT INTO files (user_id, title, kind, url, note, visibility) VALUES (?, ?, ?, ?, ?, ?)`)
        .bind(user.id, title, 'link', clean(b.url, 2000), clean(b.note, 1000), vis)
        .run();
      return ok({ id: res.meta.last_row_id });
    }
    // 管理员切换单份资料的公开范围
    if (path === 'file-visibility' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const vis = b.visibility === 'internal' ? 'internal' : 'public';
      await env.DB.prepare(`UPDATE files SET visibility = ? WHERE id = ?`).bind(vis, Number(b.id)).run();
      return ok({ visibility: vis });
    }
    if (seg[0] === 'files' && seg[2] === 'raw' && method === 'GET') {
      const id = Number(seg[1]);
      const meta = await env.DB.prepare(`SELECT visibility FROM files WHERE id = ?`).bind(id).first();
      if (!meta) return fail('文件不存在', 404);
      if (!isAdmin(user) && meta.visibility !== 'public') return fail('该文件仅管理员可查看', 403);
      const row = await env.DB.prepare(`SELECT mime, data FROM file_blobs WHERE file_id = ?`).bind(id).first();
      if (!row) return fail('文件不存在', 404);
      const d = row.data;
      let body = d;
      if (ArrayBuffer.isView(d)) body = d;
      else if (Array.isArray(d)) body = new Uint8Array(d);
      else if (typeof d === 'string') body = new TextEncoder().encode(d);
      return new Response(body, {
        headers: {
          'content-type': row.mime,
          'content-length': String(d && d.byteLength != null ? d.byteLength : body && body.byteLength != null ? body.byteLength : -1),
          'cache-control': 'private, max-age=86400',
        },
      });
    }

    // ---------- 推广体系 ----------
    // 推广员/合伙人列表（含业绩汇总）
    if (path === 'agents' && method === 'GET') {
      const { results } = await env.DB.prepare(
        `SELECT u.id, u.name, u.username, u.role, u.role_type, u.parent_id, u.channel_code, u.commission_rate, u.title, u.phone, u.team_no,
                u.partner_type, u.certified_lines, u.agreement_at, u.agreement_version, u.agreement_hash, u.agreement_pdf_url,
                p.name AS parent_name,
                (SELECT COUNT(*) FROM customers c WHERE c.source_agent_id = u.id) AS customer_count,
                (SELECT COUNT(*) FROM customers c WHERE c.source_agent_id = u.id AND c.stage = '已成交') AS closed_count
           FROM users u LEFT JOIN users p ON p.id = u.parent_id
          WHERE u.status = 'active' AND (u.role_type IN ('agent','leader') OR u.role = 'admin')
          ORDER BY u.role_type DESC, u.id ASC`
      ).all();
      return ok({ items: results });
    }
    // 设置某人为推广员/合伙人、指定上级与渠道码（仅管理员）
    if (path === 'agents' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const id = Number(b.id);
      const roleType = clean(b.role_type, 16) || 'agent';
      if (!['agent', 'leader', 'staff'].includes(roleType)) return fail('角色无效');
      if (!id) return fail('请选择成员');
      const partnerType = ['traffic', 'industry', 'resource', 'developer', 'staff'].includes(clean(b.partner_type, 16))
        ? clean(b.partner_type, 16) : 'traffic';
      // 认证业务线只允许三条高毛利线，防止乱填
      const cert = clean(b.certified_lines, 200).split(',').map(s => s.trim())
        .filter(s => ['建站服务', 'OPC招商', '公寓出租'].includes(s)).join(',');
      await env.DB.prepare(
        `UPDATE users SET role_type = ?, parent_id = ?, channel_code = ?, commission_rate = ?, partner_type = ?, certified_lines = ?, agreement_pdf_url = ? WHERE id = ?`
      ).bind(roleType, Number(b.parent_id) || 0, clean(b.channel_code, 32), Number(b.commission_rate) || 0.05, partnerType, cert, clean(b.agreement_pdf_url, 500), id).run();
      return ok();
    }
    // 佣金规则
    if (path === 'commission/rules' && method === 'GET') {
      const { results } = await env.DB.prepare(`SELECT * FROM commission_rules ORDER BY biz_line, tier`).all();
      return ok({ items: results });
    }
    if (path === 'commission/rules' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const rate = Number(b.rate);
      if (!clean(b.biz_line, 32) || !clean(b.tier, 32) || !(rate >= 0 && rate <= 1)) return fail('参数错误');
      await env.DB.prepare(
        `INSERT INTO commission_rules(biz_line, tier, rate, note) VALUES(?, ?, ?, ?)
         ON CONFLICT(biz_line, tier) DO UPDATE SET rate = excluded.rate, note = excluded.note, updated_at = datetime('now')`
      ).bind(clean(b.biz_line, 32), clean(b.tier, 32), rate, clean(b.note, 200)).run();
      return ok();
    }
    // 佣金看板：推广员看自己+下线，合伙人看本组，老板看全部
    if (path === 'commission' && method === 'GET') {
      const isBoss = isAdmin(user);
      const isLeader = user.role_type === 'leader';
      let where = '1=1', args = [];
      if (isBoss) { where = '1=1'; }
      else if (isLeader) { where = '(c.agent_id = ? OR u.parent_id = ?)'; args = [user.id, user.id]; }
      else { where = 'c.agent_id = ?'; args = [user.id]; }
      const { results: rows } = await env.DB.prepare(
        `SELECT c.*, u.name AS agent_name, u.parent_id FROM commissions c JOIN users u ON u.id = c.agent_id
          WHERE ${where} ORDER BY c.month DESC, c.id DESC LIMIT 300`
      ).bind(...args).all();
      const { results: totals } = await env.DB.prepare(
        `SELECT c.agent_id, u.name AS agent_name, u.team_no, SUM(c.amount) AS total, SUM(c.gross) AS gross
           FROM commissions c JOIN users u ON u.id = c.agent_id WHERE ${where} GROUP BY c.agent_id ORDER BY total DESC`
      ).bind(...args).all();
      return ok({ items: rows, totals, view: isBoss ? 'all' : isLeader ? 'team' : 'self' });
    }
    // 共享计佣核心：lines = [{agent_id, biz_line, tier, gross}]（gross=流水）。
    // 预估（报备数据）和核账（共绩结算单实数）都走这里，保证口径完全一致。
    async function applyCommissions(month, lines, tag) {
      const { results: rules } = await env.DB.prepare(`SELECT * FROM commission_rules`).all();
      const ruleMap = {};
      rules.forEach(r => ruleMap[r.biz_line + '|' + r.tier] = r.rate);
      const agg = {};
      const unknown = new Set();
      for (const c of lines) {
        const flow = Number(c.gross) || 0;
        if (!flow) continue;
        const key = Number(c.agent_id);
        if (!agg[key]) agg[key] = {};
        let tier = ['常规', '续费', '走量', '走量续费'].includes(c.tier) ? c.tier : '常规';
        // 走量线用 biz_line 区分档位，tier 归一到 常规/续费，保证规则表能命中
        if (c.biz_line === '海外模型走量') tier = (tier === '续费' || tier === '走量续费') ? '续费' : '常规';
        else if (tier === '走量' || tier === '走量续费') tier = tier === '走量续费' ? '续费' : '常规';
        // 一律按规则表；查不到就记下来交给调用方报错，绝不能静默按 0 计佣
        const rate = ruleMap[c.biz_line + '|' + tier];
        if (typeof rate !== 'number') { unknown.add(c.biz_line + '|' + tier); continue; }
        const lk = c.biz_line + '|' + tier;
        if (!agg[key][lk]) agg[key][lk] = { biz_line: c.biz_line, tier, gross: 0, amount: 0, rate };
        agg[key][lk].gross += flow;
        agg[key][lk].amount += flow * rate;
      }
      let n = 0;
      // 只重算销售佣金；带教奖是一次性公司支出，不随月度重算删除
      await env.DB.prepare(`DELETE FROM commissions WHERE month = ? AND status = '待结算' AND biz_line != '带教奖'`).bind(month).run();
      for (const [aid, linesMap] of Object.entries(agg)) {
        for (const v of Object.values(linesMap)) {
          await env.DB.prepare(
            `INSERT INTO commissions(agent_id, month, biz_line, gross, rate, amount, note) VALUES(?, ?, ?, ?, ?, ?, ?)`
          ).bind(Number(aid), month, v.biz_line, Math.round(v.gross * 100) / 100, v.rate, Math.round(v.amount * 100) / 100,
            tag + (v.tier.includes('续费') ? '续费月' : '首月')).run();
          n++;
        }
      }
      // 默认可发=应发；总额分配时会按准备金比例覆盖
      await env.DB.prepare(
        `UPDATE commissions SET payable_amount = amount WHERE month = ? AND status = '待结算' AND payable_amount = 0`
      ).bind(month).run();
      return { count: n, unknown: [...unknown] };
    }

    // 带教奖：直属新人首单，公司一次性发其首单佣金的 25%，单笔封顶 100 元。
    // 只算直接上级；没有二级/三级，续费不重复发；单笔订单满 500 元才触发。
    async function maybeTeachingBonus(env, agentId, order) {
      const aid = Number(agentId) || 0;
      const amount = Number(order && order.amount) || 0;
      if (!aid || amount < 500) return 0;
      const ag = await env.DB.prepare(`SELECT id, name, parent_id FROM users WHERE id = ?`).bind(aid).first();
      if (!ag || !Number(ag.parent_id)) return 0;
      const pid = Number(ag.parent_id);
      if (pid === aid) return 0;
      const parent = await env.DB.prepare(`SELECT id, role FROM users WHERE id = ? AND status='active'`).bind(pid).first();
      if (!parent || parent.role === 'admin') return 0;
      const mark = '%新势力#' + aid + ' %';
      const exists = await env.DB.prepare(
        `SELECT id FROM commissions WHERE biz_line='带教奖' AND note LIKE ? LIMIT 1`
      ).bind(mark).first();
      if (exists) return 0;
      const rule = await env.DB.prepare(
        `SELECT rate FROM commission_rules WHERE biz_line = ? AND tier = '常规' LIMIT 1`
      ).bind(order.biz_line || '算力').first();
      const rate = Number(rule && rule.rate) || 0.05;
      const bonus = Math.min(100, Math.round(amount * rate * 0.25 * 100) / 100);
      if (bonus <= 0) return 0;
      const month = /^\d{4}-\d{2}$/.test(order.month || '') ? order.month : new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 7);
      await env.DB.prepare(
        `INSERT INTO commissions(agent_id, month, biz_line, gross, rate, amount, payable_amount, status, note)
         VALUES(?, ?, '带教奖', ?, 0.25, ?, ?, '待结算', ?)`
      ).bind(pid, month, amount, bonus, bonus, '带教奖·新势力#' + aid + ' ' + (ag.name || '') + ' 首单，公司承担，一次性').run();
      await notify(env, pid, 'commission', '带教奖已入账：' + (ag.name || '新势力') + ' 首单',
        '公司另发 ¥' + bonus + '，不扣下级佣金；仅直接带人、仅首单，一次性', '/console?tab=sales');
      return bonus;
    }
    // 佣金生成（仅管理员）：按工作台报备的"客户实付流水 × 规则费率"计佣。
    // 注意：这是推广员报备的【预估数】——客户真实消费在共绩平台，我们看不到明细，
    // 正式佣金以甲方月度结算单的实际流水核账为准（commission/reconcile），多退少补。
    if (path === 'commission/generate' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const month = clean(b.month, 7) || new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 7);
      if (!/^\d{4}-\d{2}$/.test(month)) return fail('月份格式应为 YYYY-MM');
      // 账跟合同走：该月若已按共绩结算单核过账，绝不能用"报备预估"覆盖实际流水。
      // 必须显式 force 才允许重算，避免手一滑把实际数冲成预估数。
      if (b.force !== true) {
        const reconciled = await env.DB.prepare(
          `SELECT COUNT(*) n FROM commissions WHERE month = ? AND status = '待结算'
             AND (note LIKE '核账后·%' OR note LIKE '结算单导入·%' OR note LIKE '总额分配·%')`
        ).bind(month).first();
        if (Number((reconciled && reconciled.n) || 0) > 0) {
          return fail('该月已按结算单核过账（' + Number(reconciled.n) + ' 条），重新生成会用预估数覆盖实际流水。确需重算请点「按结算单核账」重做，或显式传 force', 409);
        }
        const led = await env.DB.prepare(`SELECT month FROM statement_ledger WHERE month = ?`).bind(month).first();
        if (led) return fail('该月已有结算台账（' + month + '），重新生成会覆盖实际数；确需重算请显式传 force', 409);
      }
      // 优先按「客户月度订单」计佣：一个客户一个月一单/多单都能分开算，归属按下单时快照
      const { results: orderRows } = await env.DB.prepare(
        `SELECT o.*, c.phone, c.name AS customer_name,
                COALESCE(NULLIF(o.biz_line,''), NULLIF(c.biz_line,''), '算力') AS biz_line_use,
                (SELECT MIN(x.month) FROM customer_orders x WHERE x.customer_id = c.id) AS first_month
           FROM customer_orders o JOIN customers c ON c.id = o.customer_id
          WHERE o.month = ? AND o.status = 'confirmed' AND o.agent_id > 0 AND o.amount > 0`
      ).bind(month).all();
      // 防套佣双保险：客户手机号与任何内部成员手机号相同的成交记录，不计佣（需管理员核查）
      const { results: memberPhones } = await env.DB.prepare(`SELECT phone FROM users WHERE phone != ''`).all();
      const phoneSet = new Set(memberPhones.map(x => x.phone));
      let custs = [];
      if (!orderRows.length) {
        // 兼容老数据：没有分月订单记录的客户，回退到客户最近一单
        const r = await env.DB.prepare(
          `SELECT c.*, COALESCE(NULLIF(c.order_agent_id,0), c.source_agent_id) AS agent_id,
                  u.commission_rate, u.parent_id, u.name AS agent_name
             FROM customers c
             JOIN users u ON u.id = COALESCE(NULLIF(c.order_agent_id,0), c.source_agent_id)
            WHERE c.stage = '已成交' AND COALESCE(NULLIF(c.order_agent_id,0), c.source_agent_id) > 0
              AND c.protected_until >= ?`
        ).bind(month + '-28').all();
        custs = r.results;
      }
      const lines = [];
      if (orderRows.length) {
        for (const o of orderRows) {
          if (o.phone && phoneSet.has(o.phone)) continue;
          const flow = Number(o.amount) || 0;
          if (!flow) continue;
          const first = o.first_month || o.month;
          const isRenew = first < month;
          lines.push({ agent_id: Number(o.agent_id), biz_line: o.biz_line_use, tier: isRenew ? '续费' : '常规', gross: flow });
        }
      } else {
        for (const c of custs) {
          if (c.phone && phoneSet.has(c.phone)) continue;
          const flow = Number(String(c.amount || '').replace(/[^0-9.]/g, '')) || 0;
          if (!flow) continue;
          const isRenew = c.report_date && c.report_date.slice(0, 7) < month;
          lines.push({ agent_id: c.agent_id, biz_line: c.biz_line, tier: isRenew ? '续费' : '常规', gross: flow });
        }
      }
      const r = await applyCommissions(month, lines, '');
      return ok({ month, generated: r.count, unmatched_rules: r.unknown, basis: orderRows.length ? '客户月度订单（归属按下单快照）' : '预估（报备数据），待共绩结算单核账' });
    }
    // 结算单核账（仅管理员）：共绩月度结算单下来后，把【实际流水】按人/线录入重算。
    // 客户真实消费全在甲方平台，工作台只能拿到这个月度总数——这就是我们的财务系统与甲方数据的唯一对接点。
    if (path === 'commission/reconcile' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const month = clean(b.month, 7);
      if (!month || !Array.isArray(b.flows) || !b.flows.length) return fail('请提供月份和结算单流水明细');
      const lines = [];
      for (const f of b.flows) {
        const aid = Number(f.agent_id);
        const gross = Number(f.gross) || 0;
        if (!aid || !clean(f.biz_line, 32)) continue;
        const tier = ['常规', '续费', '走量', '走量续费'].includes(f.tier) ? f.tier : '常规';
        lines.push({ agent_id: aid, biz_line: clean(f.biz_line, 32), tier, gross });
      }
      if (!lines.length) return fail('结算单明细没有有效数据');
      const r = await applyCommissions(month, lines, '核账后·');
      return ok({ month, generated: r.count, unmatched_rules: r.unknown, basis: '共绩结算单实际流水（多退少补后为准）' });
    }

    // v8.3 结算单 CSV 导入：按订单号/手机号/渠道码/姓名匹配合伙人，自动计佣；带教奖为一次性，不随重算
    if (path === 'commission/import' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const month = clean(b.month, 7);
      if (!/^\d{4}-\d{2}$/.test(month)) return fail('月份格式应为 YYYY-MM');
      if (!Array.isArray(b.rows) || !b.rows.length) return fail('没有可导入的行');
      if (b.rows.length > 5000) return fail('单次最多导入 5000 行');
      const ALLOWED = ['算力', '海外模型', '海外模型走量', '裸金属', '训力券', '服务器售卖', '建站服务', 'OPC招商', '公寓出租'];
      const normLine = (s) => {
        const t = String(s || '').trim();
        if (/海外.*走量|走量.*海外/.test(t)) return '海外模型走量';
        if (/海外|API|GPT|Claude|Gemini/i.test(t)) return '海外模型';
        if (/服务器.*售|整机.*售|买断|硬件售卖/.test(t)) return '服务器售卖';
        if (/裸金属|整机.*租|8\s*卡|八卡/.test(t)) return '裸金属';
        if (/建站|开发|小程序|官网/.test(t)) return '建站服务';
        if (/OPC|办公|孵化|工位/.test(t)) return 'OPC招商';
        if (/公寓|住宿|租房/.test(t)) return '公寓出租';
        if (/训力券|补贴/.test(t)) return '训力券';
        if (/算力|GPU|显卡|4090|5090|A100|A800|H20|H100|H200|L40/i.test(t)) return '算力';
        return t || '算力';
      };
      const { results: users } = await env.DB.prepare(
        `SELECT id, name, username, channel_code, role_type FROM users WHERE status = 'active'`
      ).all();
      const byCode = {}, byName = {}, byUsername = {};
      users.forEach(u => {
        if (u.channel_code) byCode[String(u.channel_code).toUpperCase()] = u;
        if (u.name) byName[u.name] = u;
        if (u.username) byUsername[String(u.username).toUpperCase()] = u;
      });
      const { results: custs } = await env.DB.prepare(
        `SELECT id, name, phone, source_agent_id, report_date, biz_line, upstream_order_id FROM customers`
      ).all();
      const byOrder = {}, byPhone = {};
      custs.forEach(c => {
        if (c.upstream_order_id) byOrder[c.upstream_order_id] = c;
        if (c.phone) byPhone[c.phone] = c;
      });
      const lines = [], unmatched = [];
      for (const r of b.rows) {
        const amount = Number(String(r.amount || '').replace(/[^0-9.]/g, '')) || 0;
        const orderId = clean(r.order_id, 64);
        const phone = clean(r.phone, 32);
        const code = clean(r.agent_code, 32).toUpperCase();
        const name = clean(r.agent_name, 32);
        if (!amount) { unmatched.push({ order_id: orderId, phone, agent_code: code, agent_name: name, amount, reason: '金额为空' }); continue; }
        const cust = (orderId && byOrder[orderId]) || (phone && byPhone[phone]) || null;
        let agentId = cust ? Number(cust.source_agent_id) || 0 : 0;
        if (!agentId && code) {
          const u = byCode[code] || byUsername[code];
          if (u) agentId = Number(u.id) || 0;
        }
        if (!agentId && name && byName[name]) agentId = Number(byName[name].id) || 0;
        if (!agentId) {
          unmatched.push({ order_id: orderId, phone, agent_code: code, agent_name: name, amount, reason: '未匹配到合伙人（订单号/手机号/渠道码/姓名）' });
          continue;
        }
        const bizLine = normLine(clean(r.biz_line, 32) || (cust && cust.biz_line) || '算力');
        if (!ALLOWED.includes(bizLine)) {
          unmatched.push({ order_id: orderId, phone, agent_code: code, agent_name: name, amount, reason: '业务线无法识别：' + bizLine });
          continue;
        }
        const rawTier = clean(r.tier, 16);
        const isRenew = !!(cust && cust.report_date && cust.report_date.slice(0, 7) < month);
        let tier;
        if (['常规', '续费', '走量', '走量续费'].includes(rawTier)) tier = rawTier;
        else if (rawTier === '首月') tier = '常规';
        else if (rawTier === '续费月') tier = '续费';
        else tier = isRenew ? '续费' : '常规';
        // 走量线用 biz_line 区分档位，tier 仍归一到 常规/续费，避免规则表查不到
        if (bizLine === '海外模型走量') {
          tier = (tier === '续费' || tier === '走量续费') ? '续费' : '常规';
        } else if (tier === '走量' || tier === '走量续费') {
          tier = tier === '走量续费' ? '续费' : '常规';
        }
        lines.push({ agent_id: agentId, biz_line: bizLine, tier, gross: amount });
      }
      if (!lines.length) {
        return ok({ month, generated: 0, matched: 0, unmatched_count: unmatched.length, unmatched: unmatched.slice(0, 50), total: 0 });
      }
      const r = await applyCommissions(month, lines, '结算单导入·');
      const n = r.count;
      const total = Math.round(lines.reduce((s, l) => s + l.gross, 0) * 100) / 100;
      await logEvent(env, 'statement_imported', user.id, 'statement', 0, total, 'confirmed', '',
        '导入 ' + lines.length + ' 行，未匹配 ' + unmatched.length + ' 行');
      return ok({
        month, generated: n, matched: lines.length, total,
        unmatched_count: unmatched.length, unmatched: unmatched.slice(0, 50),
        unmatched_rules: r.unknown,
        basis: '共绩结算单导入（实际流水，待对账确认）',
      });
    }
    // v8.4 只有总额时：按已确认订单占比分配，并留准备金/记差异台账
    if (path === 'commission/allocate-total' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const month = clean(b.month, 7);
      const statementTotal = Number(String(b.total || '').replace(/[^0-9.]/g, '')) || 0;
      const rawReserve = Number(b.reserve_rate) || 0;
      const reserveRate = Math.min(Math.max(rawReserve > 1 ? rawReserve / 100 : rawReserve, 0), 0.5);
      if (!/^\d{4}-\d{2}$/.test(month)) return fail('月份格式应为 YYYY-MM');
      if (!statementTotal) return fail('请填写结算单总额');
      // 优先按客户月度订单分配；没有分月订单的老数据再回退到客户最近一单
      const { results: orderRows } = await env.DB.prepare(
        `SELECT o.*, COALESCE(NULLIF(o.biz_line,''), NULLIF(c.biz_line,''), '算力') AS biz_line_use,
                (SELECT MIN(x.month) FROM customer_orders x WHERE x.customer_id = c.id) AS first_month
           FROM customer_orders o JOIN customers c ON c.id = o.customer_id
          WHERE o.month = ? AND o.status = 'confirmed' AND o.amount > 0 AND o.agent_id > 0`
      ).bind(month).all();
      let customers = [];
      if (orderRows.length) {
        customers = orderRows.map(o => ({
          id: o.customer_id, order_id: o.order_id, confirmed_amount: o.amount,
          order_agent_id: o.agent_id, biz_line: o.biz_line_use, report_date: o.first_month || o.month,
        }));
      } else {
        const { results: ev } = await env.DB.prepare(
          `SELECT DISTINCT ref_id FROM events WHERE type = 'order_confirmed' AND ref_type = 'customer' AND created_at LIKE ?`
        ).bind(month + '%').all();
        if (ev.length) {
          const ids = ev.map(x => Number(x.ref_id)).filter(Boolean);
          const ph = ids.map(() => '?').join(',');
          const { results } = await env.DB.prepare(
            `SELECT * FROM customers WHERE id IN (${ph}) AND order_status = 'confirmed' AND confirmed_amount > 0`
          ).bind(...ids).all();
          customers = results;
        } else {
          const { results } = await env.DB.prepare(
            `SELECT * FROM customers WHERE order_status = 'confirmed' AND confirmed_amount > 0`
          ).all();
          customers = results;
        }
        customers = customers.filter(c => Number(c.order_agent_id || c.source_agent_id) > 0);
      }
      const confirmedTotal = Math.round(customers.reduce((s, c) => s + Number(c.confirmed_amount || 0), 0) * 100) / 100;
      if (!customers.length || !confirmedTotal) return fail('没有带合伙人归属的已确认订单，无法按总额分配');
      const lines = [], allocs = [];
      let allocated = 0;
      customers.forEach((c, i) => {
        const weight = Number(c.confirmed_amount || 0);
        const amt = i === customers.length - 1
          ? Math.round((statementTotal - allocated) * 100) / 100
          : Math.round(statementTotal * (weight / confirmedTotal) * 100) / 100;
        if (amt <= 0) return;
        allocated = Math.round((allocated + amt) * 100) / 100;
        const agentId = Number(c.order_agent_id || c.source_agent_id) || 0;
        const bizLine = c.biz_line || '算力';
        const tier = c.report_date && c.report_date.slice(0, 7) < month ? '续费' : '常规';
        lines.push({ agent_id: agentId, biz_line: bizLine, tier, gross: amt });
        allocs.push({ customer_id: c.id, order_id: c.order_id || '', agent_id: agentId, biz_line: bizLine, amount: amt });
      });
      if (!lines.length) return fail('已确认订单没有可分配的金额');
      const r = await applyCommissions(month, lines, '总额分配·');
      const n = r.count;
      await env.DB.prepare(
        `UPDATE commissions SET reserve_rate = ?, reserve_amount = ROUND(amount * ?, 2), payable_amount = ROUND(amount * (1 - ?), 2)
          WHERE month = ? AND status = '待结算'`
      ).bind(reserveRate, reserveRate, reserveRate, month).run();
      const { results: sums } = await env.DB.prepare(
        `SELECT SUM(amount) AS amount, SUM(reserve_amount) AS reserve, SUM(payable_amount) AS payable
           FROM commissions WHERE month = ? AND status = '待结算'`
      ).bind(month).all();
      const s = sums[0] || {};
      const diff = Math.round((statementTotal - confirmedTotal) * 100) / 100;
      const ledger = {
        month, statement_total: statementTotal, confirmed_total: confirmedTotal,
        allocated_total: Math.round(allocated * 100) / 100, difference: diff,
        reserve_rate: reserveRate, reserve_total: Math.round(Number(s.reserve || 0) * 100) / 100,
        payable_total: Math.round(Number(s.payable || 0) * 100) / 100,
        customers_count: allocs.length,
        note: '按已确认订单占比分配；差异=' + diff,
      };
      await env.DB.prepare(
        `INSERT INTO statement_ledger(month, statement_total, confirmed_total, allocated_total, difference, reserve_rate, reserve_total, payable_total, customers_count, note)
         VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(month) DO UPDATE SET statement_total=excluded.statement_total, confirmed_total=excluded.confirmed_total,
           allocated_total=excluded.allocated_total, difference=excluded.difference, reserve_rate=excluded.reserve_rate,
           reserve_total=excluded.reserve_total, payable_total=excluded.payable_total, customers_count=excluded.customers_count,
           note=excluded.note, created_at=datetime('now')`
      ).bind(month, statementTotal, confirmedTotal, ledger.allocated_total, diff, reserveRate,
        ledger.reserve_total, ledger.payable_total, ledger.customers_count, ledger.note).run();
      await logEvent(env, 'statement_allocated', user.id, 'statement', 0, statementTotal, 'confirmed', '',
        '总额分配：确认订单 ' + confirmedTotal + '，差异 ' + diff + '，准备金 ' + ledger.reserve_total);
      return ok({ ...ledger, generated: n, allocations: allocs.slice(0, 50) });
    }
    // 结算台账（管理员）
    if (path === 'commission/ledger' && method === 'GET' && isAdmin(user)) {
      const month = clean(url.searchParams.get('month'), 7);
      const rows = month
        ? (await env.DB.prepare(`SELECT * FROM statement_ledger WHERE month = ?`).bind(month).all()).results
        : (await env.DB.prepare(`SELECT * FROM statement_ledger ORDER BY month DESC LIMIT 12`).all()).results;
      return ok({ items: rows });
    }
    // 收款信息：本人维护；管理员导出打款批次时使用
    if (path === 'payout/account' && method === 'GET') {
      const row = await env.DB.prepare(`SELECT payout_name, payout_bank, payout_account FROM users WHERE id = ?`).bind(user.id).first();
      return ok({ account: row || {} });
    }
    if (path === 'payout/account' && method === 'POST') {
      const b = await request.json();
      await env.DB.prepare(
        `UPDATE users SET payout_name = ?, payout_bank = ?, payout_account = ? WHERE id = ?`
      ).bind(clean(b.payout_name, 64), clean(b.payout_bank, 120), clean(b.payout_account, 64), user.id).run();
      await audit(env, user, 'payout_account_update', '本人更新收款信息', request);
      return ok();
    }

    // 打款批次：按合伙人汇总待结算佣金；财务导出 CSV 后走银行/微信批量转账
    if (path === 'payout/batch' && method === 'GET' && isAdmin(user)) {
      const month = clean(url.searchParams.get('month'), 7);
      if (!/^\d{4}-\d{2}$/.test(month)) return fail('月份格式应为 YYYY-MM');
      const { results } = await env.DB.prepare(
        `SELECT c.agent_id, u.name, u.username, u.phone, u.team_no,
                u.payout_name, u.payout_bank, u.payout_account,
                SUM(c.amount) amount,
                SUM(CASE WHEN c.payable_amount > 0 THEN c.payable_amount ELSE c.amount END) payable,
                COUNT(*) n
           FROM commissions c JOIN users u ON u.id = c.agent_id
          WHERE c.month = ? AND c.status = '待结算'
          GROUP BY c.agent_id ORDER BY payable DESC`
      ).bind(month).all();
      const total = Math.round(results.reduce((s, r) => s + Number(r.payable || 0), 0) * 100) / 100;
      return ok({ month, items: results, total, count: results.length });
    }
    if (path === 'payout/batch.csv' && method === 'GET' && isAdmin(user)) {
      const month = clean(url.searchParams.get('month'), 7);
      if (!/^\d{4}-\d{2}$/.test(month)) return fail('月份格式应为 YYYY-MM');
      const { results } = await env.DB.prepare(
        `SELECT c.agent_id, u.name, u.phone, u.team_no, u.payout_name, u.payout_bank, u.payout_account,
                SUM(c.amount) amount,
                SUM(CASE WHEN c.payable_amount > 0 THEN c.payable_amount ELSE c.amount END) payable,
                COUNT(*) n
           FROM commissions c JOIN users u ON u.id = c.agent_id
          WHERE c.month = ? AND c.status = '待结算'
          GROUP BY c.agent_id ORDER BY payable DESC`
      ).bind(month).all();
      const head = ['月份','合伙人','手机号','团号','收款户名','开户行','收款账号','应发合计','可发合计','笔数'];
      const lines = [head.map(csvCell).join(',')];
      for (const r of results) {
        lines.push([month, r.name, r.phone, r.team_no, r.payout_name || r.name, r.payout_bank, r.payout_account,
          Number(r.amount || 0).toFixed(2), Number(r.payable || 0).toFixed(2), r.n].map(csvCell).join(','));
      }
      await audit(env, user, 'payout_export', month + ' 导出 ' + results.length + ' 人', request);
      return new Response('\ufeff' + lines.join('\r\n'), {
        headers: {
          'content-type': 'text/csv; charset=utf-8',
          'content-disposition': `attachment; filename="payout-${month}.csv"`,
          'cache-control': 'no-store',
        },
      });
    }

    // 结算佣金（仅管理员）
    if (path === 'commission/settle' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const ids = Array.isArray(b.ids) ? b.ids : [Number(b.id)];
      if (!ids.length) return fail('请选择结算记录');
      if (ids.length > 500) return fail('单次最多结算 500 条');
      if (!(await checkAdminPassword(env, user, b.admin_password))) return fail('管理员密码不正确', 403);
      const taxMode = ['individual', 'business', 'company'].includes(clean(b.tax_mode, 16)) ? clean(b.tax_mode, 16) : '';
      const taxTotal = Math.max(Number(String(b.tax_amount || '').replace(/[^0-9.]/g, '')) || 0, 0);
      const payoutRef = clean(b.payout_ref, 64);
      const rows = [];
      for (const id of ids) {
        const r = await env.DB.prepare(`SELECT * FROM commissions WHERE id = ? AND status = '待结算'`).bind(Number(id)).first();
        if (r) rows.push(r);
      }
      if (!rows.length) return fail('没有待结算记录');
      const totalPayable = Math.round(rows.reduce((s, r) => s + Number(r.payable_amount || r.amount || 0), 0) * 100) / 100;
      let settled = 0, taxSum = 0, netSum = 0;
      for (const r of rows) {
        const payable = Number(r.payable_amount || r.amount || 0);
        const tax = totalPayable > 0 ? Math.min(payable, Math.round(taxTotal * (payable / totalPayable) * 100) / 100) : 0;
        const net = Math.round((payable - tax) * 100) / 100;
        await env.DB.prepare(
          `UPDATE commissions SET status = '已结算', tax_mode = ?, tax_amount = ?, net_amount = ?, payout_ref = ?, paid_at = datetime('now') WHERE id = ?`
        ).bind(taxMode, tax, net, payoutRef, r.id).run();
        settled++; taxSum = Math.round((taxSum + tax) * 100) / 100; netSum = Math.round((netSum + net) * 100) / 100;
      }
      await audit(env, user, 'commission_settle', '结算 ' + settled + ' 条 · 可发 ' + totalPayable + ' · 实发 ' + netSum + ' · 流水 ' + payoutRef, request);
      return ok({ settled, total_payable: totalPayable, tax_total: taxSum, net_total: netSum });
    }
    // 离职继承：把离职推广员的客户整体移交给接手人（仅管理员）。企微的客户继承，在工作台里做。
    if (path === 'agent-handover' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const from = Number(b.from_id), to = Number(b.to_id);
      if (!from || !to || from === to) return fail('请选择离职人和接手人');
      if (!(await checkAdminPassword(env, user, b.admin_password))) return fail('管理员密码不正确', 403);
      const taker = await env.DB.prepare(`SELECT id, name, role FROM users WHERE id = ? AND status='active'`).bind(to).first();
      if (!taker) return fail('接手人不存在或已停用');
      if (taker.role === 'admin') return fail('不能把客户转给管理员账号，请选择合伙人', 400);
      const r = await env.DB.prepare(
        `UPDATE customers SET source_agent_id = ?, owner_id = ?, updated_at = datetime('now')
          WHERE source_agent_id = ? AND protected_until > date('now')`
      ).bind(to, to, from).run();
      await notifyAdmins(env, user.id, 'handover', '客户交接完成：' + (b.from_name || ('推广员#' + from)) + ' → ' + taker.name,
        '保护期内客户 ' + (r.meta.changes || 0) + ' 名已整体移交，后续续费佣金归接手人', '/console?tab=sales');
      await audit(env, user, 'agent_handover', '#' + from + ' → #' + to + ' · ' + (r.meta.changes || 0) + ' 户', request);
      return ok({ moved: r.meta.changes || 0, to: taker.name });
    }

    // 成品合作：管理员审核 / 生成专属码与回传密钥
    if (path === 'product/applications' && method === 'GET' && isAdmin(user)) {
      const { results } = await env.DB.prepare(
        `SELECT p.*,
                (SELECT COUNT(*) FROM product_clicks c WHERE c.code = p.code) AS clicks,
                (SELECT COUNT(*) FROM product_conversions v WHERE v.code = p.code AND v.event='paid') AS conversions,
                (SELECT COALESCE(SUM(v.commission_amount),0) FROM product_conversions v WHERE v.code = p.code AND v.event='paid') AS commission
           FROM product_partners p ORDER BY CASE p.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, p.id DESC LIMIT 200`
      ).all();
      return ok({ items: results });
    }
    if (path === 'product/approve' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const id = Number(b.id);
      const status = b.status === 'rejected' ? 'rejected' : 'approved';
      const p = await env.DB.prepare(`SELECT * FROM product_partners WHERE id = ?`).bind(id).first();
      if (!p) return fail('申请不存在', 404);
      if (status === 'rejected') {
        await env.DB.prepare(`UPDATE product_partners SET status='rejected', note=? WHERE id=?`).bind(clean(b.note, 300), id).run();
        await audit(env, user, 'product_reject', '成品#' + id + ' ' + p.product_name, request);
        return ok({ status: 'rejected' });
      }
      if (!(await checkAdminPassword(env, user, b.admin_password))) return fail('管理员密码不正确', 403);
      const type = ['revshare', 'cpa', 'cpc'].includes(clean(b.commission_type, 16)) ? clean(b.commission_type, 16) : (p.commission_type || 'revshare');
      const value = Math.max(Number(b.commission_value) || Number(p.commission_value) || 0, 0);
      let code = p.code || '';
      if (!code) {
        for (let i = 0; i < 8; i++) {
          const cand = 'CP' + randHex(3).toUpperCase();
          const ex = await env.DB.prepare(`SELECT id FROM product_partners WHERE code = ?`).bind(cand).first();
          if (!ex) { code = cand; break; }
        }
        if (!code) code = 'CP' + randHex(4).toUpperCase();
      }
      const secret = p.postback_secret || randHex(16);
      await env.DB.prepare(
        `UPDATE product_partners SET status='approved', code=?, postback_secret=?, commission_type=?, commission_value=?, note=?, approved_at=datetime('now') WHERE id=?`
      ).bind(code, secret, type, value, clean(b.note, 300), id).run();
      await audit(env, user, 'product_approve', '成品#' + id + ' ' + p.product_name + ' · ' + code, request);
      return ok({ status: 'approved', code, secret, commission_type: type, commission_value: value });
    }
    if (path === 'product/partners' && method === 'GET' && isAdmin(user)) {
      const { results } = await env.DB.prepare(
        `SELECT p.id, p.product_name, p.category, p.code, p.commission_type, p.commission_value, p.status, p.approved_at,
                p.name, p.phone, p.product_url,
                (SELECT COUNT(*) FROM product_clicks c WHERE c.code = p.code) AS clicks,
                (SELECT COUNT(*) FROM product_conversions v WHERE v.code = p.code AND v.event='paid') AS conversions,
                (SELECT COALESCE(SUM(v.amount),0) FROM product_conversions v WHERE v.code = p.code AND v.event='paid') AS amount,
                (SELECT COALESCE(SUM(v.commission_amount),0) FROM product_conversions v WHERE v.code = p.code AND v.event='paid') AS commission
           FROM product_partners p WHERE p.status='approved' ORDER BY p.id DESC LIMIT 200`
      ).all();
      return ok({ items: results });
    }

    // ---------- 设置 ----------
    if (path === 'settings' && method === 'GET') {
      const keys = ['webhook_url', 'workspace_name', 'platforms'];
      const out = {};
      for (const k of keys) out[k] = await getSetting(env, k);
      out.seedImported = (await getSetting(env, 'seed_v2')) === '1';
      // 合伙人账号：脱敏，不给 webhook 与内部平台配置
      if (user.role !== 'admin') { out.webhook_url = ''; out.platforms = ''; }
      return ok({ settings: out });
    }
    if (path === 'settings' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      if (b.webhook_url !== undefined) {
        const v = clean(b.webhook_url, 500);
        if (v && !/^https:\/\//.test(v)) return fail('webhook 必须以 https:// 开头');
        await setSetting(env, 'webhook_url', v);
      }
      if (b.workspace_name !== undefined) await setSetting(env, 'workspace_name', clean(b.workspace_name, 60));
      if (b.platforms !== undefined) await setSetting(env, 'platforms', String(b.platforms || '').slice(0, 8000));
      return ok();
    }
    if (path === 'settings/webhook/test' && method === 'POST' && isAdmin(user)) {
      const hook = await getSetting(env, 'webhook_url');
      if (!hook) return fail('尚未配置 webhook 地址');
      const r = await fetch(hook, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ msgtype: 'text', text: { content: '【炽云AI工作台】通知测试：连接成功' } }),
      }).catch(() => null);
      if (!r || !r.ok) return fail('推送失败，请检查 webhook 地址');
      return ok();
    }
    if (path === 'seed' && method === 'POST') {
      const r = await importSeed(env);
      if (r.error) return fail(r.error, 500);
      return ok(r);
    }

    // ---------- 站内消息（内部沟通，合伙人不开放） ----------
    if (path === 'messages' && (method === 'GET' || method === 'POST') && !isAdmin(user)) return fail('站内消息仅内部使用', 403);
    if (path === 'messages' && method === 'GET') {
      const other = Number(url.searchParams.get('with') || 0);
      if (other) {
        await env.DB.prepare(`UPDATE messages SET read_at = datetime('now') WHERE from_id = ? AND to_id = ? AND read_at IS NULL`)
          .bind(other, user.id).run();
        const { results } = await env.DB.prepare(
          `SELECT m.*, f.name AS from_name, t.name AS to_name FROM messages m
           JOIN users f ON f.id = m.from_id JOIN users t ON t.id = m.to_id
           WHERE (m.from_id = ? AND m.to_id = ?) OR (m.from_id = ? AND m.to_id = ?)
           ORDER BY m.id ASC LIMIT 300`
        ).bind(user.id, other, other, user.id).all();
        return ok({ items: results });
      }
      const { results } = await env.DB.prepare(
        `SELECT m.id, m.from_id, m.to_id, m.content, m.created_at, m.read_at,
                f.name AS from_name, t.name AS to_name
           FROM messages m JOIN users f ON f.id = m.from_id JOIN users t ON t.id = m.to_id
           WHERE m.id IN (
             SELECT MAX(id) FROM messages WHERE from_id = ? OR to_id = ? GROUP BY
               CASE WHEN from_id = ? THEN to_id ELSE from_id END
           ) ORDER BY m.id DESC LIMIT 100`
      ).bind(user.id, user.id, user.id).all();
      const unread = await env.DB.prepare(
        `SELECT from_id AS uid, COUNT(*) AS n FROM messages WHERE to_id = ? AND read_at IS NULL GROUP BY from_id`
      ).bind(user.id).all();
      const umap = {}; (unread.results || []).forEach(r => umap[r.uid] = r.n);
      const { results: peers } = await env.DB.prepare(`SELECT id, name, title FROM users WHERE status = 'active' AND id != ? ORDER BY id`).bind(user.id).all();
      return ok({ items: results, unread: umap, peers });
    }
    if (path === 'messages' && method === 'POST') {
      const b = await request.json();
      const toId = Number(b.to_id);
      const content = clean(b.content, 2000);
      if (!toId || !content) return fail('收件人与内容必填');
      const target = await env.DB.prepare(`SELECT id, name FROM users WHERE id = ? AND status = 'active'`).bind(toId).first();
      if (!target) return fail('收件人不存在', 404);
      const r = await env.DB.prepare(`INSERT INTO messages(from_id, to_id, content) VALUES(?, ?, ?)`)
        .bind(user.id, toId, content).run();
      await notify(env, toId, 'message', user.name + ' 发来消息', content.slice(0, 100), '/console?tab=messages&with=' + user.id);
      return ok({ id: r.meta.last_row_id });
    }

    // ---------- 审批流程 ----------
    if (path === 'approvals' && method === 'GET') {
      const scope = url.searchParams.get('scope') || 'all';
      let sql = `SELECT a.*, u.name AS applicant_name, v.name AS approver_name FROM approvals a
                 JOIN users u ON u.id = a.applicant_id JOIN users v ON v.id = a.approver_id`;
      let rows;
      if (scope === 'mine') rows = await env.DB.prepare(sql + ` WHERE a.applicant_id = ? ORDER BY a.id DESC LIMIT 200`).bind(user.id).all();
      else if (scope === 'todo') rows = await env.DB.prepare(sql + ` WHERE a.approver_id = ? AND a.status = '待审批' ORDER BY a.id DESC LIMIT 200`).bind(user.id).all();
      else if (scope === 'done' && isAdmin(user)) rows = await env.DB.prepare(sql + ` WHERE a.status != '待审批' ORDER BY a.id DESC LIMIT 200`).all();
      else rows = await env.DB.prepare(sql + ` WHERE a.applicant_id = ? OR a.approver_id = ? OR ? = 1 ORDER BY a.id DESC LIMIT 200`).bind(user.id, user.id, isAdmin(user) ? 1 : 0).all();
      return ok({ items: rows.results });
    }
    if (path === 'approvals' && method === 'POST') {
      const b = await request.json();
      const title = clean(b.title, 120);
      const content = clean(b.content, 3000);
      if (!title || !content) return fail('标题与内容必填');
      const approverId = Number(b.approver_id) || await firstAdminId(env);
      const r = await env.DB.prepare(
        `INSERT INTO approvals(applicant_id, approver_id, kind, title, content, amount) VALUES(?, ?, ?, ?, ?, ?)`
      ).bind(user.id, approverId, clean(b.kind, 32) || '通用申请', title, content, clean(b.amount, 32)).run();
      await notify(env, approverId, 'approval', '待审批：' + title, user.name + ' 提交了申请，请及时处理', '/console?tab=approvals&scope=todo');
      return ok({ id: r.meta.last_row_id });
    }
    if (seg[0] === 'approvals' && seg.length === 2 && method === 'GET') {
      const r = await env.DB.prepare(
        `SELECT a.*, u.name AS applicant_name, v.name AS approver_name FROM approvals a
         JOIN users u ON u.id = a.applicant_id JOIN users v ON v.id = a.approver_id WHERE a.id = ?`
      ).bind(Number(seg[1])).first();
      if (!r) return fail('记录不存在', 404);
      return ok({ item: r });
    }
    if (seg[0] === 'approvals' && seg.length === 2 && method === 'PUT') {
      const r = await env.DB.prepare(`SELECT * FROM approvals WHERE id = ?`).bind(Number(seg[1])).first();
      if (!r) return fail('记录不存在', 404);
      const b = await request.json();
      const status = clean(b.status, 16);
      if (!['通过', '驳回', '撤回'].includes(status)) return fail('状态无效');
      if (status !== '撤回' && Number(r.approver_id) !== user.id && !isAdmin(user)) return fail('只有审批人可以操作', 403);
      if (status === '撤回' && Number(r.applicant_id) !== user.id) return fail('只有申请人可以撤回', 403);
      if (r.status !== '待审批') return fail('该申请已处理');
      await env.DB.prepare(`UPDATE approvals SET status = ?, handle_note = ?, handled_at = datetime('now'), updated_at = datetime('now') WHERE id = ?`)
        .bind(status, clean(b.handle_note, 500), r.id).run();
      await notify(env, r.applicant_id, 'approval', '审批' + status + '：' + r.title, (b.handle_note ? '备注：' + clean(b.handle_note, 100) : '你的申请已处理'), '/console?tab=approvals&scope=mine');
      return ok();
    }

    // ---------- 站内通知 ----------
    if (path === 'notifications' && method === 'GET') {
      const { results } = await env.DB.prepare(`SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 100`).bind(user.id).all();
      const u = await env.DB.prepare(`SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND read = 0`).bind(user.id).first();
      return ok({ items: results, unread: u.n });
    }
    if (path === 'notifications/read' && method === 'POST') {
      const b = await request.json();
      if (b.id) await env.DB.prepare(`UPDATE notifications SET read = 1 WHERE id = ? AND user_id = ?`).bind(Number(b.id), user.id).run();
      else await env.DB.prepare(`UPDATE notifications SET read = 1 WHERE user_id = ?`).bind(user.id).run();
      return ok();
    }

    // ---------- 知识资料（密级：public 对合伙人可见，internal 仅管理员）----------
    if (path === 'docs' && method === 'GET') {
      const boss = isAdmin(user);
      const cat = clean(url.searchParams.get('category'), 32);
      const q = clean(url.searchParams.get('q'), 60);
      let sql = `SELECT id, title, category, summary, source, tags, visibility, created_at, length(content) AS size FROM docs`;
      const where = [], args = [];
      if (!boss) where.push(`visibility = 'public'`);
      if (cat) { where.push(`category = ?`); args.push(cat); }
      if (q) { where.push(`(title LIKE ? OR summary LIKE ? OR content LIKE ?)`); const k = '%' + q + '%'; args.push(k, k, k); }
      if (where.length) sql += ' WHERE ' + where.join(' AND ');
      sql += ` ORDER BY id DESC LIMIT 300`;
      const { results } = await env.DB.prepare(sql).bind(...args).all();
      const cats = await env.DB.prepare(
        `SELECT category, COUNT(*) AS n FROM docs${boss ? '' : ` WHERE visibility='public'`} GROUP BY category ORDER BY n DESC`
      ).all();
      return ok({ items: results, categories: cats.results, scope: boss ? 'all' : 'public' });
    }
    if (path === 'docs' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const title = clean(b.title, 120);
      if (!title) return fail('标题必填');
      const vis = b.visibility === 'public' ? 'public' : 'internal';
      await env.DB.prepare(`INSERT INTO docs(title, category, summary, content, source, tags, visibility) VALUES(?, ?, ?, ?, ?, ?, ?)`)
        .bind(title, clean(b.category, 32) || '综合', clean(b.summary, 500), clean(b.content, 8000), clean(b.source, 300), clean(b.tags, 200), vis).run();
      return ok();
    }
    // 管理员切换单份资料的公开范围（独立路径，避开 docs/:id 路由）
    if (path === 'doc-visibility' && method === 'POST' && isAdmin(user)) {
      const b = await request.json();
      const vis = b.visibility === 'public' ? 'public' : 'internal';
      await env.DB.prepare(`UPDATE docs SET visibility = ?, updated_at = datetime('now') WHERE id = ?`)
        .bind(vis, Number(b.id)).run();
      return ok({ visibility: vis });
    }
    if (seg[0] === 'docs' && seg.length === 2 && method === 'GET') {
      const r = await env.DB.prepare(`SELECT * FROM docs WHERE id = ?`).bind(Number(seg[1])).first();
      if (!r) return fail('资料不存在', 404);
      if (!isAdmin(user) && r.visibility !== 'public') return fail('该资料仅管理员可查看', 403);
      return ok({ item: r });
    }
    if (seg[0] === 'docs' && seg.length === 2 && method === 'DELETE' && isAdmin(user)) {
      await env.DB.prepare(`DELETE FROM docs WHERE id = ?`).bind(Number(seg[1])).run();
      return ok();
    }

    return fail('接口不存在: ' + path, 404);
  } catch (e) {
    return fail('服务异常：' + (e && e.message ? e.message : String(e)), 500);
  }
}


