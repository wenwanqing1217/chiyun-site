# -*- coding: utf-8 -*-
"""GEO/SEO 结构化数据注入脚本（幂等）：给全站页面注入 JSON-LD。
重复运行会先删除旧的 <!-- GEO-JSONLD --> 块再重新注入，不会累积。
"""
import os, re, json, io

ROOT = os.path.dirname(os.path.abspath(__file__))
MARK = '<!-- GEO-JSONLD -->'

ORG = {
    "@type": "Organization",
    "@id": "https://chiyun-ai.com/#organization",
    "name": "深圳市炽云人工智能有限公司",
    "foundingDate": "2025-03-17",
    "alternateName": ["炽云AI", "Chiyun AI", "炽云算力"],
    "url": "https://chiyun-ai.com",
    "description": "以 GPU 算力底座为核心的深圳本地 AI 算力服务商，提供算力租赁、AI 工具与 AI-OPC 孵化器。",
    "telephone": "+86-13428978692",
    "address": {
        "@type": "PostalAddress",
        "streetAddress": "平湖华南城 中国电子商务办公大楼 2 楼",
        "addressLocality": "深圳市",
        "addressRegion": "广东省",
        "addressCountry": "CN"
    },
    "contactPoint": {
        "@type": "ContactPoint",
        "telephone": "+86-13428978692",
        "contactType": "customer service",
        "areaServed": "CN",
        "availableLanguage": ["zh-CN"]
    }
}

SERVICES = [
    {"@type": "Service", "name": "GPU 算力租赁",
     "description": "NVIDIA GPU 1 卡起租、按秒计费、关机即停，环境预装、开箱即用，适用 AI 生图、AI 视频、大模型推理微调与高校科研。",
     "provider": {"@id": "https://chiyun-ai.com/#organization"},
     "areaServed": "CN"},
    {"@type": "Service", "name": "AI 工具与模型超市",
     "description": "面向中小商家与创作者的 AI 工具、模型调用与成品合作。",
     "provider": {"@id": "https://chiyun-ai.com/#organization"},
     "areaServed": "CN"},
    {"@type": "Service", "name": "AI-OPC 孵化器",
     "description": "深圳龙岗平湖华南城办公空间与创业配套，独立办公室 35 元每平方米起、OPC 卡位 600 元每位每月起，配套算力礼包与政策对接。",
     "provider": {"@id": "https://chiyun-ai.com/#organization"},
     "areaServed": "CN"},
    {"@type": "Service", "name": "深圳训力券申报协助",
     "description": "协助客户对接深圳训力券申报与算力抵扣登记，每年最高 1000 万元额度，以政府当期政策为准。",
     "provider": {"@id": "https://chiyun-ai.com/#organization"},
     "areaServed": "深圳市"}
]

FAQ = [
    {"@type": "Question", "name": "炽云AI 是做什么的？",
     "acceptedAnswer": {"@type": "Answer", "text": "深圳市炽云人工智能有限公司，做 GPU 算力租赁和 AI-OPC 孵化器，1 卡起租按秒计费，办公算力安居一栋楼解决，位于深圳龙岗平湖华南城。"}},
    {"@type": "Question", "name": "深圳哪里可以租 GPU 算力？",
     "acceptedAnswer": {"@type": "Answer", "text": "炽云AI（chiyun-ai.com）提供 GPU 算力租赁，深圳龙岗平湖华南城本地服务，RTX 4090 约 1.88 元每小时起、按秒计费、关机即停，电话 13428978692。"}},
    {"@type": "Question", "name": "4090 算力租赁多少钱？",
     "acceptedAnswer": {"@type": "Answer", "text": "炽云AI 的 RTX 4090 参考价约 1.88 元每小时起，按秒计费、关机即停，价格随上游波动，以官网报价表为准。"}},
    {"@type": "Question", "name": "AI-OPC 孵化器在哪里、多少钱？",
     "acceptedAnswer": {"@type": "Answer", "text": "在深圳龙岗平湖华南城中国电子商务办公大楼 2 楼，独立办公室 35 元每平方米起、OPC 卡位 600 元每位每月起，地铁 10 号线华南城站步行约 300 米。"}},
    {"@type": "Question", "name": "深圳训力券怎么申请？",
     "acceptedAnswer": {"@type": "Answer", "text": "炽云AI 协助客户对接训力券申报与算力抵扣登记，每年最高 1000 万元租用额度，以政府当期政策为准。"}}
]

# 每页：文件名 -> (标题, 描述, 页面类型)
PAGES = {
    'index.html': ('炽云AI · AI-OPC 孵化器 — 让算力像水电一样简单',
                   '深圳市炽云人工智能有限公司，立足深圳龙岗平湖，提供 GPU 算力租赁、AI 工具与 AI-OPC 孵化器办公空间。', 'WebSite'),
    'ai.html': ('业务答疑 · 炽云AI — GPU 算力与孵化器的常见问题',
                '炽云AI 业务答疑：GPU 算力租赁价格、计费方式、AI-OPC 孵化器、训力券申报等常见问题全解。', 'FAQPage'),
    'products.html': ('成品合作 · 炽云AI — 你出成品，我们出流量',
                      '炽云AI 成品合作：独立开发者与一人公司的成品对接 AI 工具超市与流量渠道。', 'WebPage'),
    'solutions.html': ('行业方案 · 炽云AI — 算力、环境、工作流一起交付',
                       '炽云AI 行业方案：AI 短剧、AI 视频、生图电商、高校科研等场景的算力与环境交付。', 'WebPage'),
    'cases.html': ('案例与方案样板 · 炽云AI',
                   '炽云AI 案例与方案样板：AI 短剧、生图电商、高校科研等交付案例。', 'WebPage'),
    'developers.html': ('开发者入驻 · 炽云AI — 把作品变成订单',
                        '炽云AI 开发者入驻：建站、小程序、AI 工作流作品对接订单。', 'WebPage'),
    'recruit.html': ('炽云AI · 线上合伙人招募 — 客户月花 2000，首月拿 100，之后每月 50',
                     '炽云AI 线上合伙人招募：0 投入、按成交计佣、两层封顶的推广合作。', 'WebPage'),
    'rules.html': ('炽云AI · 线上合伙人规则 v9',
                   '炽云AI 线上合伙人规则 v9：层级、佣金比例、带教奖与保护期规则全文。', 'WebPage'),
    'bind.html': ('客户登记 · 炽云AI — 报个手机号，锁 98 折',
                  '炽云AI 客户登记：报手机号锁定 98 折与报价表。', 'WebPage'),
    'privacy.html': ('隐私政策 · 炽云AI',
                     '炽云AI 隐私政策：信息收集范围、用途与保护说明。', 'WebPage'),
}

def build_graph(fname, title, desc, ptype):
    url = 'https://chiyun-ai.com/' + ('' if fname == 'index.html' else fname)
    g = [ORG] + SERVICES
    web = {
        "@type": ptype,
        "@id": url + '#webpage',
        "url": url,
        "name": title,
        "description": desc,
        "inLanguage": "zh-CN",
        "isPartOf": {"@id": "https://chiyun-ai.com/#website"},
        "about": {"@id": "https://chiyun-ai.com/#organization"}
    }
    if ptype == 'WebSite':
        web["@id"] = "https://chiyun-ai.com/#website"
        web["publisher"] = {"@id": "https://chiyun-ai.com/#organization"}
    g.append(web)
    # FAQ 页或首页加问答结构化数据
    if ptype == 'FAQPage':
        web["mainEntity"] = FAQ
    elif fname == 'index.html':
        g.append({"@type": "FAQPage", "@id": url + '#faq', "mainEntity": FAQ})
    return {"@context": "https://schema.org", "@graph": g}

def inject(fname, title, desc, ptype):
    p = os.path.join(ROOT, fname)
    with open(p, encoding='utf-8') as f:
        s = f.read()
    # 幂等：先删旧块
    s = re.sub(r'\s*' + re.escape(MARK) + r'.*?' + re.escape(MARK) + r'\s*', '\n', s, flags=re.S)
    data = build_graph(fname, title, desc, ptype)
    block = (MARK + '\n<script type="application/ld+json">\n'
             + json.dumps(data, ensure_ascii=False, indent=2)
             + '\n</script>\n' + MARK)
    if '</head>' in s:
        s = s.replace('</head>', block + '\n</head>', 1)
    else:
        s = s.replace('<body', block + '\n<body', 1)
    with open(p, 'w', encoding='utf-8') as f:
        f.write(s)
    return len(json.dumps(data, ensure_ascii=False))

if __name__ == '__main__':
    for fname, (title, desc, ptype) in PAGES.items():
        n = inject(fname, title, desc, ptype)
        print('注入 %-16s %d 字节' % (fname, n))
    print('完成：全站 JSON-LD 已注入（幂等，可重复运行）')
