<div align="center">
  <img src="./assets/banner.jpg" alt="VibeHunt - Black-Box Security Auditor for AI-Generated Web Apps" width="100%" />

  <br />
  <br />

  <p>
    <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/Vers%C3%A3o-0.2.0-0ea5e9?style=for-the-badge" alt="Versao 0.2.0" />
    <img src="https://img.shields.io/badge/M%C3%B3dulos-13-10b981?style=for-the-badge" alt="13 Modulos" />
    <img src="https://img.shields.io/badge/CVSS-v4.0-f59e0b?style=for-the-badge" alt="CVSS v4.0" />
    <img src="https://img.shields.io/badge/SARIF-2.1.0-6366f1?style=for-the-badge&logo=github&logoColor=white" alt="SARIF 2.1.0" />
    <img src="https://img.shields.io/badge/Status-Em%20desenvolvimento-ef4444?style=for-the-badge" alt="Em desenvolvimento" />
  </p>

  <p>
    <a href="#por-que-criei-isso">Por que criei</a> ·
    <a href="#como-funciona">Arquitetura</a> ·
    <a href="#módulos-de-auditoria">Módulos</a> ·
    <a href="#instalação">Instalação</a> ·
    <a href="#como-usar">Uso</a> ·
    <a href="#limites-conhecidos">Limites</a>
  </p>
</div>

---

Estou desenvolvendo o **VibeHunt** desde **27/11/2026** com a ideia de cobrir um buraco bem específico: auditar, de forma externa (black-box) e não destrutiva, aplicações web geradas com ferramentas de IA como Lovable, Bolt.new, v0, Cursor e Replit.

> [!NOTE]
> Já deixo avisado logo de cara que a ferramenta ainda não está perfeita. Várias heurísticas podem gerar falsos positivos dependendo de como o bundler empacotou o JavaScript, e ainda existem casos de borda que estou ajustando aos poucos. Se você testar em um projeto seu e encontrar algo estranho, vale abrir uma issue ou sugerir correção.

<div align="center">
  <img src="./assets/preview.svg" alt="Exemplo de execução do VibeHunt no terminal" width="92%" />
</div>

---

## Por que criei isso

A maioria dos scanners voltados para "vibe coding" no GitHub só olha o repositório local atrás de regex simples. Na prática, boa parte dos problemas mais graves em apps gerados por IA só aparece depois do deploy: uma tabela do Supabase esquecida sem RLS, uma chave `service_role` minificada dentro de um chunk do front, um source map `.js.map` aberto entregando o código TypeScript inteiro, ou um endpoint `/api/chat` exposto com SDK rodando no navegador.

O VibeHunt recebe uma URL que você controla (ou tem autorização explícita para auditar), baixa os chunks JS servidos pelo front e executa checagens somente leitura em cima disso.

---

## Como funciona

```mermaid
flowchart LR
    URL["URL Alvo"] --> CRAWL["Crawler + Subpáginas<br/>(ou --browser Playwright)"]
    CRAWL --> FP["Fingerprinting<br/>(Lovable, Bolt, Next.js, BaaS)"]
    CRAWL --> MAPS["Reconstrução de<br/>.js.map (Source Maps)"]
    MAPS --> MODS["13 Módulos Concorrentes<br/>Secrets · BaaS · APIs · Auth · IA · Headers"]
    FP --> MODS
    MODS --> SCORE["Deduplicação + CVSS v4.0<br/>Nota A–F (0–100)"]
    SCORE --> OUT["Saídas:<br/>Terminal · JSON · SARIF · HTML · MD · Fix Prompt"]
```

---

## Módulos de auditoria

| Módulo | Foco principal | O que verifica |
| :--- | :--- | :--- |
| `sourcemaps` | Source Maps | Procura arquivos `.js.map`, reconstrói os arquivos originais na memória para os outros módulos analisarem e busca comentários de segurança inacabados (`TODO: add auth`, bypass temporário). |
| `secrets` | Segredos & Entropia | Combina assinaturas de provedores (OpenAI, Anthropic, Stripe, Resend, Groq, GitHub, AWS, URIs de banco) com entropia de Shannon e decodificação de JWT para pegar `service_role` mesmo quando o nome da variável foi minificado. |
| `supply_chain` | Dependências & CVEs | Lista scripts de terceiros sem SRI, dependências de CDN sem versão fixada e consulta vulnerabilidades conhecidas na API do OSV.dev. |
| `supabase` | BaaS (Supabase) | Extrai URL e `anon_key` do bundle, lê o schema PostgREST (`/rest/v1/`), testa leitura anônima com `limit=1` para sinalizar tabelas sem RLS (sem despejar registros inteiros), checa `/auth/v1/settings`, buckets do Storage e referências a Edge Functions. |
| `other_baas` | Outros BaaS | Verifica leitura pública em Firebase RTDB (`/.json?shallow=true`), coleções comuns no Firestore, PocketBase e inventaria endpoints Convex e Appwrite. |
| `nextjs` | Next.js & REST APIs | Testa rotas `/api/*` descobertas atrás de respostas JSON com campos sensíveis sem autenticação, busca stack traces em produção, mapeia IDs de Server Actions e procura padrões de mass assignment ou IDOR no bundle. |
| `graphql_trpc` | GraphQL & tRPC | Verifica introspecção aberta (`__schema`), suporte a batching, IDEs expostas (GraphiQL/Playground) e procedimentos tRPC acessíveis sem sessão. |
| `auth` | Sessão & Cookies | Analisa flags de `Set-Cookie` (`Secure`, `HttpOnly`, `SameSite`), tokens salvos em `localStorage` ou `sessionStorage`, travas de admin feitas só no front e redirecionamentos abertos por query string. |
| `access_diff` | Isolamento de Acesso | Compara respostas JSON somente leitura entre uma sessão autenticada (`-H`) e uma segunda sessão (`-C`) ou requisição anônima para detectar rotas privadas sem isolamento de usuário. |
| `payments` | Lógica de Pagamento | Procura chamadas de checkout no front que enviam preço, valor ou créditos direto do navegador e lista rotas de webhook referenciadas no cliente. |
| `surfaces` | Fetch & Uploads | Inventaria rotas de proxy/fetch de URL e upload de arquivos para revisão de endurecimento. |
| `ai` | Integrações LLM | Identifica `dangerouslyAllowBrowser: true` em SDKs de LLM, chamadas diretas para APIs de provedores no browser e rotas de IA descobertas. |
| `headers` | Headers & CORS | Avalia HSTS, diretivas de CSP (respeitando `nonce`/`strict-dynamic`), proteção contra clickjacking, `nosniff`, Referrer-Policy, Permissions-Policy, CORS permissivo e headers que expõem a stack. |

---

## Instalação

Requer **Python 3.10 ou superior**:

```bash
git clone https://github.com/Drakkiosauro/vibehunt.git
cd vibehunt
pip install -e ".[dev]"
```

Para habilitar a descoberta dinâmica de SPAs com Chromium headless (`--browser`):

```bash
pip install -e ".[browser]"
playwright install chromium
```

---

## Como usar

Listar todos os módulos disponíveis:

```bash
vibehunt modules
```

Rodar uma auditoria completa em um alvo autorizado:

```bash
vibehunt scan https://meu-app.exemplo.com --verbose
```

Rodar com navegador headless (para SPAs que carregam chunks sob demanda) ou escolher módulos específicos:

```bash
vibehunt scan https://meu-app.exemplo.com --browser
vibehunt scan https://meu-app.exemplo.com --modules secrets,supabase,headers
vibehunt scan https://meu-app.exemplo.com --exclude supply_chain --offline
```

Comparar controle de acesso entre duas contas de teste (ou sessão autenticada vs anônima):

```bash
vibehunt scan https://meu-app.exemplo.com \
  -H "Authorization: Bearer TOKEN_CONTA_A" \
  -C "Authorization: Bearer TOKEN_CONTA_B"
```

Exportar relatórios (JSON, SARIF para GitHub Code Scanning, Markdown, HTML escuro autossuficiente ou um prompt de correção pronto para colar no Cursor/Lovable):

```bash
vibehunt scan https://meu-app.exemplo.com \
  --json relatorio.json \
  --sarif relatorio.sarif \
  --html relatorio.html \
  --md relatorio.md \
  --fix-prompt correcoes.txt
```

> [!TIP]
> Para usar em pipelines de CI/CD (GitHub Actions, GitLab CI) e falhar o build automaticamente quando surgir algo crítico ou alto, adicione `--fail-on high` (retorna código de saída `2`).

<details>
<summary><strong>Ver todas as opções do comando <code>vibehunt scan</code></strong></summary>

| Flag | Curta | Descrição |
| :--- | :--- | :--- |
| `--modules` | `-m` | Lista de módulos separados por vírgula para executar |
| `--exclude` | `-e` | Lista de módulos separados por vírgula para pular |
| `--timeout` | `-t` | Timeout por requisição HTTP em segundos (padrão: `10.0`) |
| `--concurrency` | `-c` | Máximo de requisições HTTP simultâneas (padrão: `10`) |
| `--max-chunks` | — | Limite de chunks JS baixados por scan (padrão: `40`) |
| `--max-pages` | — | Limite de subpáginas internas rastreadas (padrão: `8`) |
| `--browser` | — | Renderiza o alvo via Playwright Chromium para chunks dinâmicos |
| `--header` | `-H` | Header HTTP principal (`Chave: Valor`), repetível |
| `--compare-header` | `-C` | Header da sessão secundária para o módulo `access_diff` |
| `--offline` | — | Desativa consultas externas à API do OSV.dev |
| `--insecure` | — | Desativa verificação de certificado TLS (ambientes locais) |
| `--verbose` | `-v` | Exibe detalhes completos de remediação e métricas CVSS no terminal |
| `--json` / `--sarif` / `--md` / `--html` / `--fix-prompt` | — | Exporta o relatório nos respectivos formatos |
| `--fail-on` | — | Retorna exit code `2` se houver achados `critical`, `high`, `medium` ou `low` |

</details>

---

## Rodando os testes

```bash
pytest -v
```

---

## Limites conhecidos

- A renderização dinâmica com `--browser` depende do extra opcional `playwright`. Sem ela, o scanner analisa HTML, subpáginas e chunks estáticos.
- Detecção de mass assignment, IDOR e lógica de pagamento no front é estática por regex: serve como ponto de partida para revisão manual, não como prova definitiva.
- A ferramenta não dispara payloads ativos de injeção (XSS/SQLi/SSRF); o foco é auditoria não destrutiva de postura, arquitetura e vazamentos.
- O score de exposição (0 a 100) é uma soma ponderada simples dos achados e não substitui uma análise de risco feita por humanos.

---

> [!CAUTION]
> **Aviso de uso:** Use o VibeHunt apenas em aplicações próprias ou em ambientes onde você tenha autorização explícita por escrito para auditar. O projeto foi escrito para ajudar desenvolvedores e analistas a encontrar configurações expostas antes que vire incidente.
