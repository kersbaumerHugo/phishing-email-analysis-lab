from email import policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
import hashlib

OUTPUT_DIR = Path("samples")
OUTPUT_DIR.mkdir(exist_ok=True)


def write_eml(filename: str, msg: EmailMessage):
    path = OUTPUT_DIR / filename
    raw = msg.as_bytes(policy=policy.SMTPUTF8)
    path.write_bytes(raw)
    print(f"[+] Created {path}")


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------
# Sample 01 - Phishing: credential harvesting
# ---------------------------------------------------------------------

msg1 = EmailMessage()
msg1["From"] = "Microsoft Security <security@microsoft-security.example.com>"
msg1["To"] = "Employee1 <employee1@example.org>"
msg1["Subject"] = "Ação necessária: sua senha expira hoje"
msg1["Date"] = formatdate(localtime=True)
msg1["Message-ID"] = make_msgid(domain="microsoft-security.example.com")
msg1["Reply-To"] = "Suporte Conta <suporte-conta@example.net>"
msg1["Return-Path"] = "<bounce@mailer-example.net>"
msg1["Received"] = "from unknown-host.example.net (unknown-host.example.net [203.0.113.45]) by mail.example.org with ESMTP id ABC123 for <employee1@example.org>; Fri, 26 Jun 2026 10:12:00 -0300"
msg1["Authentication-Results"] = "mail.example.org; spf=fail smtp.mailfrom=mailer-example.net; dkim=none; dmarc=fail header.from=microsoft-security.example.com"

body1 = """Olá,

Detectamos que sua senha do Microsoft 365 expira hoje.

Para evitar o bloqueio da sua conta, acesse o portal abaixo e confirme suas credenciais:

https://login-microsoft.security-example.com/reset

Caso não realize a validação em até 2 horas, seu acesso poderá ser suspenso.

Atenciosamente,
Equipe de Segurança
"""

msg1.set_content(body1)
write_eml("sample-01-credential-phishing.eml", msg1)


# ---------------------------------------------------------------------
# Sample 02 - Phishing: suspicious HTML attachment
# ---------------------------------------------------------------------

msg2 = EmailMessage()
msg2["From"] = "Financeiro <financeiro@empresa-cobranca.example.com>"
msg2["To"] = "Employee2 <employee2@example.org>"
msg2["Subject"] = "Boleto em aberto - pagamento urgente"
msg2["Date"] = formatdate(localtime=True)
msg2["Message-ID"] = make_msgid(domain="empresa-cobranca.example.com")
msg2["Reply-To"] = "financeiro-cobranca@example.net"
msg2["Return-Path"] = "<bounce@bulkmail.example.net>"
msg2["Received"] = "from bulkmail.example.net (bulkmail.example.net [198.51.100.27]) by mail.example.org with ESMTP id DEF456 for <employee2@example.org>; Fri, 26 Jun 2026 11:35:00 -0300"
msg2["Authentication-Results"] = "mail.example.org; spf=softfail smtp.mailfrom=bulkmail.example.net; dkim=fail header.d=empresa-cobranca.example.com; dmarc=fail header.from=empresa-cobranca.example.com"

body2 = """Prezado cliente,

Identificamos um boleto em aberto vinculado ao seu CPF/CNPJ.

O não pagamento poderá gerar multa e negativação.

O boleto atualizado está em anexo.

Atenciosamente,
Departamento Financeiro
"""

html_attachment = """<html>
  <body>
    <h2>Boleto atualizado</h2>
    <p>Clique no botão abaixo para visualizar o boleto:</p>
    <a href="https://pagamento-seguro.example.net/boleto?id=123456">Visualizar boleto</a>
  </body>
</html>
"""

msg2.set_content(body2)
msg2.add_attachment(html_attachment, subtype="html", filename="boleto_urgente.html")
write_eml("sample-02-html-attachment-phishing.eml", msg2)
print("[i] SHA256 simulated attachment boleto_urgente.html:")
print(sha256_text(html_attachment))


# ---------------------------------------------------------------------
# Sample 03 - False positive: legitimate awareness training
# ---------------------------------------------------------------------

msg3 = EmailMessage()
msg3["From"] = "Security Awareness <awareness@company.example.com>"
msg3["To"] = "Employee3 <employee3@example.org>"
msg3["Subject"] = "Treinamento obrigatório: conscientização contra phishing"
msg3["Date"] = formatdate(localtime=True)
msg3["Message-ID"] = make_msgid(domain="company.example.com")
msg3["Reply-To"] = "security-team@company.example.com"
msg3["Return-Path"] = "<bounces@training.company.example.com>"
msg3["Received"] = "from training.company.example.com (training.company.example.com [192.0.2.55]) by mail.example.org with ESMTP id GHI789 for <employee3@example.org>; Fri, 26 Jun 2026 14:20:00 -0300"
msg3["Authentication-Results"] = "mail.example.org; spf=pass smtp.mailfrom=training.company.example.com; dkim=pass header.d=company.example.com; dmarc=pass header.from=company.example.com"

body3 = """Olá,

Você foi inscrito no treinamento obrigatório de conscientização contra phishing.

Acesse o curso no portal oficial da empresa:

https://training.company.example.com/course/phishing-awareness

Prazo de conclusão: 7 dias.

Em caso de dúvidas, entre em contato com security-team@company.example.com.

Atenciosamente,
Time de Segurança da Informação
"""

msg3.set_content(body3)
write_eml("sample-03-false-positive-awareness.eml", msg3)


# ---------------------------------------------------------------------
# Sample 04 - Phishing: typosquatting with Cyrillic 'i'
# ---------------------------------------------------------------------

msg4 = EmailMessage()
msg4["From"] = "Microsoft Support <support@mіcrosoft.example.com>"
msg4["To"] = "Employee4 <employee4@example.org>"
msg4["Subject"] = "Aviso urgente: confirmação de conta necessária"
msg4["Date"] = formatdate(localtime=True)
msg4["Message-ID"] = make_msgid(domain="mіcrosoft.example.com")
msg4["Reply-To"] = "conta-suporte@example.net"
msg4["Return-Path"] = "<bounce@mailer-example.net>"
msg4["Received"] = "from unknown-host.example.net (unknown-host.example.net [203.0.113.78]) by mail.example.org with ESMTP id JKL012 for <employee4@example.org>; Fri, 26 Jun 2026 12:45:00 -0300"
msg4["Authentication-Results"] = "mail.example.org; spf=fail smtp.mailfrom=mailer-example.net; dkim=none; dmarc=fail header.from=mіcrosoft.example.com"

body4 = """Olá,

Recebemos uma tentativa de acesso incomum em sua conta Microsoft.

Para proteger sua conta, confirme sua identidade clicando no link abaixo:

https://login-mіcrosoft.example.com/verify

Caso contrário, o acesso poderá ser bloqueado em até 30 minutos.

Atenciosamente,
Equipe de Suporte
"""

msg4.set_content(body4)
write_eml("sample-04-typosquatting-cyrillic-i.eml", msg4)
