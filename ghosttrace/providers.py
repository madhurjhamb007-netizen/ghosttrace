"""Static reference tables used by the correlation engine.

These tables map publicly documented hostnames, record values and domains to
well-known organisations. Every organisation identified through a table is
marked as *inferred* in the graph because the mapping is based on reference
data rather than a direct statement by the organisation.
"""
from __future__ import annotations

# ------------------------------------------------------------------ email providers
# domain -> (service name, organisation)
FREE_EMAIL_PROVIDERS: dict[str, tuple[str, str]] = {
    "gmail.com": ("Gmail", "Google LLC"),
    "googlemail.com": ("Gmail", "Google LLC"),
    "outlook.com": ("Outlook.com / Hotmail", "Microsoft Corporation"),
    "hotmail.com": ("Outlook.com / Hotmail", "Microsoft Corporation"),
    "live.com": ("Outlook.com / Hotmail", "Microsoft Corporation"),
    "msn.com": ("Outlook.com / Hotmail", "Microsoft Corporation"),
    "hotmail.co.uk": ("Outlook.com / Hotmail", "Microsoft Corporation"),
    "hotmail.fr": ("Outlook.com / Hotmail", "Microsoft Corporation"),
    "hotmail.de": ("Outlook.com / Hotmail", "Microsoft Corporation"),
    "outlook.co.uk": ("Outlook.com / Hotmail", "Microsoft Corporation"),
    "yahoo.com": ("Yahoo Mail", "Yahoo! Inc."),
    "ymail.com": ("Yahoo Mail", "Yahoo! Inc."),
    "rocketmail.com": ("Yahoo Mail", "Yahoo! Inc."),
    "yahoo.co.uk": ("Yahoo Mail", "Yahoo! Inc."),
    "yahoo.co.in": ("Yahoo Mail", "Yahoo! Inc."),
    "yahoo.fr": ("Yahoo Mail", "Yahoo! Inc."),
    "yahoo.de": ("Yahoo Mail", "Yahoo! Inc."),
    "yahoo.es": ("Yahoo Mail", "Yahoo! Inc."),
    "yahoo.it": ("Yahoo Mail", "Yahoo! Inc."),
    "yahoo.ca": ("Yahoo Mail", "Yahoo! Inc."),
    "yahoo.com.au": ("Yahoo Mail", "Yahoo! Inc."),
    "icloud.com": ("iCloud Mail", "Apple Inc."),
    "me.com": ("iCloud Mail", "Apple Inc."),
    "mac.com": ("iCloud Mail", "Apple Inc."),
    "proton.me": ("Proton Mail", "Proton AG"),
    "protonmail.com": ("Proton Mail", "Proton AG"),
    "protonmail.ch": ("Proton Mail", "Proton AG"),
    "pm.me": ("Proton Mail", "Proton AG"),
    "gmx.com": ("GMX", "1&1 Mail & Media GmbH"),
    "gmx.net": ("GMX", "1&1 Mail & Media GmbH"),
    "gmx.de": ("GMX", "1&1 Mail & Media GmbH"),
    "gmx.at": ("GMX", "1&1 Mail & Media GmbH"),
    "gmx.ch": ("GMX", "1&1 Mail & Media GmbH"),
    "mail.com": ("mail.com", "1&1 Mail & Media GmbH"),
    "email.com": ("mail.com", "1&1 Mail & Media GmbH"),
    "usa.com": ("mail.com", "1&1 Mail & Media GmbH"),
    "zoho.com": ("Zoho Mail", "Zoho Corporation"),
    "zohomail.com": ("Zoho Mail", "Zoho Corporation"),
    "zoho.eu": ("Zoho Mail", "Zoho Corporation"),
    "zoho.in": ("Zoho Mail", "Zoho Corporation"),
    "yandex.com": ("Yandex Mail", "Yandex"),
    "yandex.ru": ("Yandex Mail", "Yandex"),
    "ya.ru": ("Yandex Mail", "Yandex"),
    "yandex.by": ("Yandex Mail", "Yandex"),
    "yandex.kz": ("Yandex Mail", "Yandex"),
    "tutanota.com": ("Tuta", "Tuta GmbH"),
    "tutanota.de": ("Tuta", "Tuta GmbH"),
    "tuta.io": ("Tuta", "Tuta GmbH"),
    "tuta.com": ("Tuta", "Tuta GmbH"),
    "fastmail.com": ("Fastmail", "Fastmail Pty Ltd"),
    "fastmail.fm": ("Fastmail", "Fastmail Pty Ltd"),
    "aol.com": ("AOL Mail", "Yahoo! Inc."),
    "hey.com": ("HEY", "Basecamp LLC"),
    "mail.ru": ("Mail.ru", "VK Group"),
    "inbox.ru": ("Mail.ru", "VK Group"),
    "list.ru": ("Mail.ru", "VK Group"),
    "bk.ru": ("Mail.ru", "VK Group"),
    "qq.com": ("QQ Mail", "Tencent"),
    "163.com": ("NetEase Mail", "NetEase"),
    "126.com": ("NetEase Mail", "NetEase"),
    "yeah.net": ("NetEase Mail", "NetEase"),
    "sina.com": ("Sina Mail", "Sina"),
    "naver.com": ("Naver Mail", "Naver Corp."),
    "daum.net": ("Daum Mail", "Kakao"),
    "hanmail.net": ("Hanmail", "Kakao"),
    "web.de": ("Web.de", "1&1 Mail & Media GmbH"),
    "t-online.de": ("T-Online", "Deutsche Telekom"),
    "orange.fr": ("Orange Mail", "Orange S.A."),
    "wanadoo.fr": ("Orange Mail", "Orange S.A."),
    "free.fr": ("Free", "Free SAS"),
    "laposte.net": ("La Poste", "La Poste"),
    "comcast.net": ("Xfinity / Comcast", "Comcast Corporation"),
    "verizon.net": ("Verizon", "Verizon Communications"),
    "att.net": ("AT&T", "AT&T Inc."),
    "sbcglobal.net": ("AT&T", "AT&T Inc."),
    "bellsouth.net": ("AT&T", "AT&T Inc."),
    "btinternet.com": ("BT", "BT Group"),
    "shaw.ca": ("Shaw", "Rogers Communications"),
    "rogers.com": ("Rogers", "Rogers Communications"),
    "bigpond.com": ("BigPond", "Telstra"),
    "libero.it": ("Libero", "Italiaonline"),
    "virgilio.it": ("Virgilio", "Italiaonline"),
    "seznam.cz": ("Seznam", "Seznam.cz"),
    "wp.pl": ("WP", "Grupa WP"),
    "o2.pl": ("O2", "Grupa WP"),
    "interia.pl": ("Interia", "Grupa WP"),
    "rambler.ru": ("Rambler", "Rambler Group"),
    "ukr.net": ("Ukr.net", "Ukr.net"),
    "rediffmail.com": ("Rediffmail", "Rediff.com"),
    "hushmail.com": ("Hushmail", "Hush Communications"),
    "posteo.de": ("Posteo", "Posteo e.K."),
    "mailbox.org": ("mailbox.org", "mailbox.org"),
    "runbox.com": ("Runbox", "Runbox AS"),
    "startmail.com": ("StartMail", "StartMail B.V."),
    "disroot.org": ("Disroot", "Disroot"),
    "riseup.net": ("Riseup", "Riseup Networks"),
}

# ------------------------------------------------------------------ mail infrastructure
# MX hostname suffix -> (provider, organisation)
MAIL_INFRASTRUCTURE_PROVIDERS: dict[str, tuple[str, str]] = {
    "mail.protection.outlook.com": ("Microsoft 365 (Exchange Online)", "Microsoft Corporation"),
    "outlook.office365.com": ("Microsoft 365 (Exchange Online)", "Microsoft Corporation"),
    "google.com": ("Google Workspace / Gmail", "Google LLC"),
    "googlemail.com": ("Google Workspace / Gmail", "Google LLC"),
    "zoho.com": ("Zoho Mail", "Zoho Corporation"),
    "zoho.eu": ("Zoho Mail", "Zoho Corporation"),
    "zoho.in": ("Zoho Mail", "Zoho Corporation"),
    "zoho.com.au": ("Zoho Mail", "Zoho Corporation"),
    "zohomail.com": ("Zoho Mail", "Zoho Corporation"),
    "zohoapps.com": ("Zoho Mail", "Zoho Corporation"),
    "protonmail.ch": ("Proton Mail", "Proton AG"),
    "proton.me": ("Proton Mail", "Proton AG"),
    "protonmail.com": ("Proton Mail", "Proton AG"),
    "yahoodns.net": ("Yahoo Mail", "Yahoo! Inc."),
    "pphosted.com": ("Proofpoint Essentials", "Proofpoint, Inc."),
    "mimecast.com": ("Mimecast", "Mimecast Limited"),
    "barracudanetworks.com": ("Barracuda Email Security", "Barracuda Networks, Inc."),
    "iphmx.com": ("Cisco Email Security", "Cisco Systems, Inc."),
    "improvmx.com": ("ImprovMX", "ImprovMX"),
    "mx.cloudflare.net": ("Cloudflare Email Routing", "Cloudflare, Inc."),
    "secureserver.net": ("GoDaddy Email", "GoDaddy Inc."),
    "emailsrvr.com": ("Rackspace Email", "Rackspace Technology"),
    "amazonaws.com": ("Amazon WorkMail / SES", "Amazon Web Services, Inc."),
    "amazonses.com": ("Amazon SES", "Amazon Web Services, Inc."),
    "qq.com": ("Tencent Exmail", "Tencent"),
    "163.com": ("NetEase Enterprise Mail", "NetEase"),
    "mail.ru": ("Mail.ru Business", "VK Group"),
    "icloud.com": ("iCloud Mail", "Apple Inc."),
    "fastmail.com": ("Fastmail", "Fastmail Pty Ltd"),
    "tutanota.de": ("Tuta", "Tuta GmbH"),
    "tuta.io": ("Tuta", "Tuta GmbH"),
    "tuta.com": ("Tuta", "Tuta GmbH"),
    "gmx.net": ("IONOS / GMX Mail", "IONOS SE"),
    "gmx.com": ("IONOS / GMX Mail", "IONOS SE"),
    "gmx.de": ("IONOS / GMX Mail", "IONOS SE"),
    "ui-dns.org": ("IONOS / GMX Mail", "IONOS SE"),
    "ui-dns.net": ("IONOS / GMX Mail", "IONOS SE"),
    "ui-dns.de": ("IONOS / GMX Mail", "IONOS SE"),
    "ui-dns.biz": ("IONOS / GMX Mail", "IONOS SE"),
    "kundenserver.de": ("IONOS Mail", "IONOS SE"),
    "ionos.com": ("IONOS Mail", "IONOS SE"),
    "1and1.com": ("IONOS Mail", "IONOS SE"),
    "hostinger.com": ("Hostinger / Titan Mail", "Hostinger International"),
    "titan.email": ("Hostinger / Titan Mail", "Hostinger International"),
    "worksmobile.com": ("Naver Works", "Naver Corp."),
    "trendmicro.com": ("Trend Micro Email Security", "Trend Micro"),
    "sophos.com": ("Sophos Email", "Sophos Group"),
    "fireeyecloud.com": ("Trellix Email Security", "Trellix"),
    "mailcontrol.com": ("Forcepoint Email Security", "Forcepoint"),
    "messagelabs.com": ("Symantec / Broadcom Email Security", "Broadcom Inc."),
    "symanteccloud.com": ("Symantec / Broadcom Email Security", "Broadcom Inc."),
    "yandex.net": ("Yandex Mail", "Yandex"),
    "yandex.ru": ("Yandex Mail", "Yandex"),
    "seznam.cz": ("Seznam Email", "Seznam.cz"),
    "mailbox.org": ("mailbox.org", "mailbox.org"),
    "posteo.de": ("Posteo", "Posteo e.K."),
    "ovh.net": ("OVH Mail", "OVHcloud"),
    "ovh.com": ("OVH Mail", "OVHcloud"),
    "gandi.net": ("Gandi Mail", "Gandi SAS"),
    "dreamhost.com": ("DreamHost Email", "DreamHost"),
    "mailhostbox.com": ("MailHostBox", "MailHostBox"),
}

# ------------------------------------------------------------------ DNS providers
_DNS_PROVIDER_SUFFIXES: dict[str, tuple[str, str]] = {
    "cloudflare.com": ("Cloudflare DNS", "Cloudflare, Inc."),
    "domaincontrol.com": ("GoDaddy DNS", "GoDaddy Inc."),
    "registrar-servers.com": ("Namecheap BasicDNS", "Namecheap, Inc."),
    "nsone.net": ("NS1", "NS1 (IBM)"),
    "azure-dns.com": ("Azure DNS", "Microsoft Corporation"),
    "azure-dns.net": ("Azure DNS", "Microsoft Corporation"),
    "azure-dns.org": ("Azure DNS", "Microsoft Corporation"),
    "googledomains.com": ("Google Cloud DNS", "Google LLC"),
    "google.com": ("Google Cloud DNS", "Google LLC"),
    "digitalocean.com": ("DigitalOcean DNS", "DigitalOcean, LLC"),
    "linode.com": ("Akamai / Linode DNS", "Akamai Technologies"),
    "ovh.net": ("OVHcloud DNS", "OVHcloud"),
    "ovh.com": ("OVHcloud DNS", "OVHcloud"),
    "ovh.ca": ("OVHcloud DNS", "OVHcloud"),
    "dnsimple.com": ("DNSimple", "DNSimple Corporation"),
    "dynect.net": ("Oracle Dyn", "Oracle Corporation"),
    "ultradns.com": ("UltraDNS", "Vercara"),
    "ultradns.net": ("UltraDNS", "Vercara"),
    "ultradns.org": ("UltraDNS", "Vercara"),
    "ultradns.biz": ("UltraDNS", "Vercara"),
    "vercel-dns.com": ("Vercel DNS", "Vercel Inc."),
    "netlify.com": ("Netlify DNS", "Netlify, Inc."),
    "cloudns.net": ("ClouDNS", "ClouDNS"),
    "he.net": ("Hurricane Electric DNS", "Hurricane Electric"),
    "gandi.net": ("Gandi DNS", "Gandi SAS"),
    "dnspod.net": ("DNSPod", "Tencent"),
    "alidns.com": ("Alibaba Cloud DNS", "Alibaba Group"),
    "huaweicloud-dns.com": ("Huawei Cloud DNS", "Huawei"),
    "huaweicloud-dns.net": ("Huawei Cloud DNS", "Huawei"),
    "huaweicloud-dns.org": ("Huawei Cloud DNS", "Huawei"),
    "name.com": ("Name.com DNS", "Name.com, Inc."),
    "porkbun.com": ("Porkbun DNS", "Porkbun LLC"),
    "dnsmadeeasy.com": ("DNS Made Easy", "Tiggee LLC"),
    "worldnic.com": ("Network Solutions DNS", "Newfold Digital"),
    "register.com": ("Register.com DNS", "Newfold Digital"),
    "wixdns.net": ("Wix DNS", "Wix.com Ltd."),
    "squarespace.com": ("Squarespace DNS", "Squarespace, Inc."),
    "wpengine.com": ("WP Engine DNS", "WP Engine, Inc."),
    "stackpathdns.com": ("StackPath DNS", "StackPath, LLC"),
    "yandex.net": ("Yandex DNS", "Yandex"),
    "reg.ru": ("REG.RU DNS", "REG.RU"),
    "beget.com": ("Beget DNS", "Beget"),
    "sedo.com": ("Sedo DNS", "Sedo GmbH"),
    "afternic.com": ("Afternic DNS", "Afternic"),
    "dan.com": ("Dan.com DNS", "Dan.com"),
    "buydomains.com": ("Afternic / BuyDomains", "Newfold Digital"),
    "parkingcrew.net": ("ParkingCrew DNS", "Team Internet Group"),
    "bodis.com": ("Bodis DNS", "Bodis LLC"),
    "above.com": ("Above.com DNS", "Above.com"),
    "spaceship.com": ("Spaceship DNS", "Namecheap, Inc."),
    "dnsowl.com": ("NameSilo DNS", "NameSilo, LLC"),
    "namebrightdns.com": ("NameBright DNS", "NameBright"),
    "hostinger.com": ("Hostinger DNS", "Hostinger International"),
    "ui-dns.org": ("IONOS DNS", "IONOS SE"),
    "ui-dns.net": ("IONOS DNS", "IONOS SE"),
    "ui-dns.de": ("IONOS DNS", "IONOS SE"),
    "ui-dns.com": ("IONOS DNS", "IONOS SE"),
    "1and1.com": ("IONOS DNS", "IONOS SE"),
    "bluehost.com": ("Bluehost DNS", "Newfold Digital"),
    "hostgator.com": ("HostGator DNS", "Newfold Digital"),
    "dreamhost.com": ("DreamHost DNS", "DreamHost, LLC"),
    "siteground.net": ("SiteGround DNS", "SiteGround"),
    "fabulous.com": ("Fabulous DNS", "Fabulous.com"),
    "dynadot.com": ("Dynadot DNS", "Dynadot LLC"),
    "epik.com": ("Epik DNS", "Epik LLC"),
    "sav.com": ("Sav DNS", "Sav.com, LLC"),
    "dnsv1.com": ("Xserver DNS", "Xserver Inc."),
    "dnsv2.com": ("Xserver DNS", "Xserver Inc."),
    "dnsv3.com": ("Xserver DNS", "Xserver Inc."),
    "dnsv4.com": ("Xserver DNS", "Xserver Inc."),
    "sakura.ne.jp": ("Sakura Internet DNS", "Sakura Internet Inc."),
    "ns1p.net": ("Akamai Edge DNS", "Akamai Technologies"),
    "akam.net": ("Akamai Edge DNS", "Akamai Technologies"),
    "akamaiedge.net": ("Akamai Edge DNS", "Akamai Technologies"),
    "awsdns": ("Amazon Route 53", "Amazon Web Services, Inc."),  # contains-token match
}

# ------------------------------------------------------------------ TXT verification
# lower-case prefix -> (organisation, description)
TXT_VERIFICATION_PREFIXES: list[tuple[str, str, str]] = [
    ("google-site-verification=", "Google", "Google site/service verification record"),
    ("ms=", "Microsoft", "Microsoft 365 tenant verification record (MS=ms...)"),
    ("atlassian-domain-verification=", "Atlassian", "Atlassian domain verification record"),
    ("stripe-verification=", "Stripe", "Stripe domain verification record"),
    ("openai-domain-verification=", "OpenAI", "OpenAI domain verification record"),
    ("facebook-domain-verification=", "Meta", "Meta domain verification record"),
    ("apple-domain-verification=", "Apple", "Apple domain verification record"),
    ("docusign=", "DocuSign", "DocuSign domain verification record"),
    ("zoom-verification=", "Zoom", "Zoom domain verification record"),
    ("adobe-idp-site-verification=", "Adobe", "Adobe domain verification record"),
    ("cisco-ci-domain-verification=", "Cisco", "Cisco domain verification record"),
    ("shopify-verification=", "Shopify", "Shopify domain verification record"),
]

# ------------------------------------------------------------------ CAA issuers
# lower-case value suffix -> organisation label
CAA_ISSUERS: dict[str, str] = {
    "letsencrypt.org": "Let's Encrypt (ISRG)",
    "digicert.com": "DigiCert",
    "sectigo.com": "Sectigo",
    "comodoca.com": "Sectigo (Comodo CA)",
    "comodo.com": "Sectigo (Comodo CA)",
    "pki.goog": "Google Trust Services",
    "amazon.com": "Amazon Trust Services",
    "amazontrust.com": "Amazon Trust Services",
    "awstrust.com": "Amazon Trust Services",
    "globalsign.com": "GlobalSign",
    "entrust.net": "Entrust",
    "entrust.com": "Entrust",
    "godaddy.com": "GoDaddy",
    "ssl.com": "SSL.com",
    "harica.gr": "HARICA",
    "buypass.com": "Buypass",
    "certum.pl": "Certum",
    "actalis.it": "Actalis",
    "swisssign.com": "SwissSign",
    "d-trust.net": "D-TRUST",
    "quovadisglobal.com": "QuoVadis",
    "certainly.com": "Certainly",
    "zerossl.com": "ZeroSSL",
}

# ------------------------------------------------------------------ manual links
# Platforms that cannot be checked reliably without authentication or that block
# automated requests. GhostTrace never tries to bypass such restrictions; it
# only offers manual verification links.
MANUAL_PLATFORMS: list[tuple[str, str]] = [
    ("X (Twitter)", "https://x.com/{u}"),
    ("Instagram", "https://www.instagram.com/{u}/"),
    ("TikTok", "https://www.tiktok.com/@{u}"),
    ("Facebook", "https://www.facebook.com/{u}"),
    ("LinkedIn", "https://www.linkedin.com/in/{u}"),
    ("Twitch", "https://www.twitch.tv/{u}"),
    ("npm", "https://www.npmjs.com/~{u}"),
    ("Pinterest", "https://www.pinterest.com/{u}/"),
]


# ------------------------------------------------------------------ lookup helpers
def _suffix_match(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def lookup_free_email_provider(domain: str) -> tuple[str, str] | None:
    return FREE_EMAIL_PROVIDERS.get(domain.lower().rstrip("."))


def identify_mail_provider(host: str) -> tuple[str, str] | None:
    """Match an MX hostname to a known mail provider using longest suffix."""
    host = host.lower().rstrip(".")
    best: tuple[int, tuple[str, str]] | None = None
    for suffix, ident in MAIL_INFRASTRUCTURE_PROVIDERS.items():
        if _suffix_match(host, suffix):
            if best is None or len(suffix) > best[0]:
                best = (len(suffix), ident)
    return best[1] if best else None


def identify_dns_provider(nameserver_host: str) -> tuple[str, str] | None:
    """Match a nameserver hostname to a known DNS provider."""
    host = nameserver_host.lower().rstrip(".")
    best: tuple[int, tuple[str, str]] | None = None
    for suffix, ident in _DNS_PROVIDER_SUFFIXES.items():
        if "." not in suffix:
            # Token match (e.g. awsdns-12.org / awsdns-34.com)
            if suffix in host:
                if best is None or len(suffix) > best[0]:
                    best = (len(suffix), ident)
            continue
        if _suffix_match(host, suffix):
            if best is None or len(suffix) > best[0]:
                best = (len(suffix), ident)
    return best[1] if best else None


def identify_txt_verification(record: str) -> tuple[str, str] | None:
    """Return ``(organisation, description)`` if a TXT record is a known verification."""
    lowered = record.strip().lower()
    for prefix, org, description in TXT_VERIFICATION_PREFIXES:
        if lowered.startswith(prefix):
            return org, description
    return None


def identify_caa_issuer(value: str) -> str | None:
    cleaned = value.strip().strip('"').lower().rstrip(".")
    if not cleaned:
        return None
    if cleaned in CAA_ISSUERS:
        return CAA_ISSUERS[cleaned]
    for suffix, org in CAA_ISSUERS.items():
        if cleaned.endswith("." + suffix):
            return org
    return cleaned if "." in cleaned else None
