# Cheat Sheet - Email Authentication para SOC N1

## 1. Campos importantes do header

| Campo | O que significa | Como usar na análise |
|---|---|---|
| From | Remetente visível ao usuário | Pode ser falsificado |
| Reply-To | Endereço de resposta | Suspeito se diferente do domínio esperado |
| Return-Path | Caminho de retorno/bounce | Ajuda a ver domínio real de envio |
| Received | Cadeia de servidores | Ajuda a rastrear origem |
| Authentication-Results | Resultado SPF/DKIM/DMARC | Campo central para análise |
| DKIM-Signature | Assinatura DKIM | Ver domínio assinante e selector |

## 2. SPF

SPF valida se o IP/servidor remetente está autorizado a enviar pelo domínio.

Comando:

```bash
dig TXT dominio.com +short
```
Resultados comuns:

|Resultado|Significado|
|---|---|
|pass|IP Autorizado|
|fail|IP Não Autorizado|
|softfail|Provavelmente não autorizado|
|neutral|Sem conclusão|
|none|Sem SPF|

## 3. DKIM
DKIM valida assinatura criptográfica da mensagem.

Campo importante:
```
DKIM-Signature: d=dominio.com; s=selector;
```

Consulta:
```bash
dig TXT selector._domainkey.dominio.com +short
```
## 4. DMARC
DMARC define política quando SPF/DKIM falham e exige alinhamento com o domínio do From.

Consulta:
```bash
dig TXT _dmarc.dominio.com +short
```

| Política|Significado|
| --- | --- |
|p=none| Monitorar|
|p=quarantine| Enviar para spam/quarentena|
|p=reject|Rejeitar|

## 5. Sinais suspeitos
 - From diferente de Return-Path
  - Reply-To externo ou estranho
   - SPF fail/softfail