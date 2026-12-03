# hubsaude-cliente-python

[![Version](https://img.shields.io/badge/Version-0.2.0-yellow)](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/CHANGELOG.md)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue)](https://www.python.org/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

Biblioteca cliente Python do HubSaúde para obtenção de *access tokens*
via [SMART Backend Services](https://hl7.org/fhir/smart-app-launch/backend-services.html)
(SMART-on-FHIR), combinando `client_credentials` e `private_key_jwt`
(RFC 7523).

O ponto de entrada é `hubsaude_cliente.builder.SmartTokenClientBuilder`,
que produz um `hubsaude_cliente.client.SmartTokenClient` já validado
(fail-fast) e pronto para assinar o JWT *client assertion* com o
material criptográfico do estabelecimento e negociar o token no
endpoint OAuth 2.0. O pacote reúne os colaboradores internos dessa
jornada: estratégias de assinatura (`SigningStrategy` — PEM, PKCS#12 e
HSM/PKCS#11 já implementados), configuração TLS/mTLS (`TlsContextProvider`
— com implementações concretas prontas para PEM, PKCS#12 e trust anchor
customizado), tolerância a falhas com retry exponencial, cache de token
por scope e propagação de contexto de trace W3C.

**Status:** `0.2.0`, em desenvolvimento iterativo, seguindo para  
a fase de testes.

## Dependência

```bash
pip install hubsaude-cliente
```

Publicado no [PyPI](https://pypi.org/project/hubsaude-cliente/). Para
usar a versão de desenvolvimento (branch `develop`), instale a partir do
código-fonte:

```bash
git clone https://github.com/sesgo-ti/hubsaude-cliente-python.git
cd hubsaude-cliente-python
pip install -e .
```

Cada versão publicada também tem o sdist, a wheel e o SBOM CycloneDX
anexados à
[GitHub Release](https://github.com/sesgo-ti/hubsaude-cliente-python/releases)
correspondente (ver
[Publicação de nova versão](#publicação-de-nova-versão-release)).

O extra opcional `hsm` (`pip install "hubsaude-cliente[hsm]"`) traz a
dependência `python-pkcs11`, necessária apenas para quem usa
`strategy_factory.from_pkcs11` (assinatura via HSM/smart token). Quem
usa só PEM ou PKCS#12 não precisa desse extra.

## Política da API pública

Enquanto a biblioteca estiver na série `0.x`, sua API é provisória:
versões `MINOR` podem introduzir mudanças incompatíveis e versões
`PATCH` preservam compatibilidade. A partir de `1.0.0`, a evolução
seguirá estritamente o
[Versionamento Semântico 2.0.0](https://semver.org/lang/pt-BR/) (mesma
política descrita em [`CONTRIBUTING.md`](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/CONTRIBUTING.md)).

A API pública atual é o conjunto exportado por `hubsaude_cliente`
(`__all__` em `__init__.py`):

| Símbolo | Descrição |
|---|---|
| `SmartTokenError` | Exceção de domínio para falhas de parsing/resposta inesperada do servidor de autorização. |
| `SigningStrategy` | `Protocol` que abstrai o mecanismo de assinatura digital. |
| `TraceContext` | Geração e formatação do contexto de trace W3C (`traceparent`). |
| `SigningSettings` / `ResolvedSigning` | Configuração agregada de assinatura (fonte de chave, algoritmo JWT) e o resultado da sua resolução. O `kid` do JWT é configurado à parte, via `SmartTokenClientBuilder.key_id()`. |
| `TlsSettings` | Configuração agregada de TLS/mTLS (certificado de cliente, trust anchor). |

`SmartTokenClientBuilder`/`SmartTokenClient` (o ponto de entrada
público equivalente ao `SmartTokenClient` de outras linguagens do
portfólio) **não** são reexportados na raiz do pacote — importe-os de
`hubsaude_cliente.builder`/`hubsaude_cliente.client` diretamente, mesma
convenção usada pelos demais colaboradores internos (`algorithms`,
`defaults`, `exceptions.SigningError`, `fault_tolerance`, `ports`,
`retry`, `token_cache`, `pem_loader`, `strategy_factory`,
`ssl_context_factory`, `key_certificate_consistency`,
`private_key_signing_strategy`, `pkcs11_signing_strategy`,
`response_guard`, `error_classifier`, `discovery`) — não expostos na
raiz do pacote e podem mudar sem aviso.

## Uso básico

```python
from hubsaude_cliente.builder import SmartTokenClientBuilder

client = (
    SmartTokenClientBuilder()
    .client_id("meu-client-id")
    .token_endpoint("https://auth.hubsaude.exemplo/token")
    .private_key_pem("/caminho/para/chave-privada.pem")
    .certificate_pem("/caminho/para/certificado.pem")
    .build()
)

access_token = client.obtain_token(scope="system/Patient.rs")
# Envie access_token no header Authorization das chamadas FHIR.
# Não registre o token em logs.

client.close()  # ou use `with SmartTokenClientBuilder()...build() as client`
```

O endpoint de token do HubSaúde exige mTLS. Por isso o exemplo usa o
mesmo par de chave e certificado para assinar o `client_assertion` e
para o handshake TLS. O builder confere se a chave corresponde ao
certificado (RF-15). Se o material estiver num bundle PKCS#12, use só
`.client_key_store(path, bytearray(b"senha"))`, que resolve os dois
lados de uma vez.

Sem outra configuração, o certificado do servidor é validado pelo trust
store do sistema. Em homologação ou com o simulador local, acrescente
`.server_trust_anchor("/caminho/para/ca-do-servidor.pem")`.

`tls_context_provider()` continua disponível para quem precisa de uma
implementação própria de `hubsaude_cliente.ports.TlsContextProvider`,
como na rotação dinâmica de certificado vinda de um cofre. Ele não pode
ser combinado com `certificate_pem()`, `client_key_store()` ou
`server_trust_anchor()`.

`SmartTokenClientBuilder`/`SmartTokenClient` não são reexportados na
raiz do pacote (`hubsaude_cliente`) — importe-os diretamente de
`hubsaude_cliente.builder`/`hubsaude_cliente.client`.

## Ciclo de vida, cache e erros

O pacote já define duas exceções de domínio, ambas preservando a causa
original (`__cause__`) quando fornecida:

| Exceção | Uso | API pública |
|---|---|---|
| `SmartTokenError` | Falhas de parsing de PEM/JSON, configuração inválida ou resposta inesperada do servidor de autorização. | Sim |
| `SigningError` | Falhas durante a operação de assinatura digital, usada por implementações de `SigningStrategy`. | Ainda não exportada na raiz do pacote |

O cache de tokens (`TokenCacheStrategy`, em `token_cache.py`) é
thread-safe por scope, com margem de expiração configurável
(`margin_seconds`) e janela LRU de tamanho fixo (`max_entries`); uma
entrada expirada — ou dentro da margem de renovação — é removida no
próprio acesso (eviction antecipada). É orquestrado por
`SmartTokenClient` (single-flight por scope via *lock striping* +
*double-checked locking*, ver [Resiliência em
produção](#resiliência-em-produção)) e exposto na API pública via
`client.invalidate_cache(scope=None)`. O ciclo de vida do cliente
(fechamento idempotente via `close()`/context manager, que aguarda
operações em voo — `_ReadersWriterLock` privado — e invalida o cache
antes de liberar recursos) também já está implementado; a invalidação
automática de cache após `401` é apenas uma recomendação de integração
externa (não implementada pelo SDK).

## Fontes de chave (`SigningStrategy`)

A escolha de onde a chave privada reside é a decisão arquitetural mais
relevante para uma integração de produção. O contrato está definido em
`hubsaude_cliente.SigningStrategy` — um `typing.Protocol`
`@runtime_checkable` com um único método:

```python
class SigningStrategy(Protocol):
    def sign(self, data: bytes) -> bytes: ...
```

`sign` recebe os bytes a assinar (tipicamente `header.payload` do JWT)
e retorna a assinatura digital em formato raw (não Base64).
Implementações concretas sinalizam falhas com `SigningError`.

Cinco fontes já têm factory pronta em `hubsaude_cliente.strategy_factory`,
além do contrato (`Protocol`) e de um fake para testes
(`tests/fakes.py::FakeSigningStrategy`):

| Fonte | Factory | Uso via builder |
|---|---|---|
| Arquivo PEM (com/sem senha) | `from_pem_file(path, password=None)` | `.private_key_pem(path, password=None)` |
| String PEM (ex.: variável de ambiente) | `from_pem_string(pem_content, password=None, source=...)` | — (uso direto da factory + `.signing_strategy(...)`) |
| Chave já carregada em memória | `from_private_key(private_key)` | — (uso direto da factory + `.signing_strategy(...)`, ex.: chave vinda de um cofre como OpenBao) |
| Bundle PKCS#12 | `from_pkcs12(data, password)` | `.client_key_store(path, password)` (resolve também o certificado de cliente para mTLS) |
| HSM/smart token via PKCS#11 | `from_pkcs11(pkcs11_module_path, token_label, key_label, user_pin)` | — (uso direto da factory + `.signing_strategy(...)`) |

### Tamanho mínimo de chave

Já implementado: `pem_loader.validate_minimum_key_size` rejeita chaves
RSA com módulo menor que 2048 bits e chaves EC com curva menor que
P-256 (NIST SP 800-57), com mensagem indicando a origem da chave.
Vale para todas as fontes de chave RSA/EC: as factories
`from_pem_file`/`from_pem_string`/`from_pkcs12` e
`load_pkcs12_key_and_certificate` (usada por `.client_key_store()`)
validam diretamente, e `from_private_key` valida na construção de
`PrivateKeySigningStrategy`. Chaves que não saem do hardware
(PKCS#11) não passam por essa checagem — o tamanho é definido na
geração dentro do token.

### PKCS#12 direto

Já implementado: `strategy_factory.from_pkcs12(path, password)` carrega
chave e certificado de um bundle PKCS#12 e retorna uma `SigningStrategy`
pronta (combine com `.signing_strategy(...)` no builder se só precisar
do lado de assinatura). Para o caso comum — o mesmo bundle serve tanto
para assinar o `client_assertion` quanto para o certificado de cliente
em mTLS — use `.client_key_store(path, password)` no builder, que
resolve os dois de uma vez via `strategy_factory.load_pkcs12_key_and_certificate`.

### HSM via PKCS#11

Já implementado: `strategy_factory.from_pkcs11(pkcs11_module_path,
token_label, key_label, user_pin)` cria uma `SigningStrategy` que nunca
extrai a chave privada do hardware — guarda só um handle de sessão PKCS#11.
Requer o extra opcional `hsm` (`pip install "hubsaude-cliente[hsm]"`,
dependência `python-pkcs11`) e uma biblioteca PKCS#11 do fabricante do
token (ex.: `libsofthsm2.so` para testes/homologação com
[SoftHSM2](https://github.com/opendnssec/SoftHSMv2)). Combine com
`.signing_strategy(...)` no builder — não há método de conveniência
dedicado no builder para PKCS#11, já que a configuração (módulo, token,
PIN) não tem um equivalente natural de "caminho de arquivo".

### OpenBao / chave já carregada

Sem um método de conveniência dedicado, mas já possível via o contrato
genérico: `.signing_strategy(strategy_factory.from_private_key(chave))`
no builder aceita qualquer instância que satisfaça `SigningStrategy`,
incluindo uma chave já carregada em memória (ex.: obtida de um cofre
como OpenBao).

Essa estratégia cobre só a assinatura do `client_assertion`. O mesmo
vale para `from_pem_string`. Como `.certificate_pem()` exige
`.private_key_pem()`, o mTLS com chave em memória é configurado com
`.tls_context_provider(...)` e um `TlsSettings` montado com a chave e o
certificado.

```python
from hubsaude_cliente import TlsSettings, strategy_factory
from hubsaude_cliente.builder import SmartTokenClientBuilder


class ProvedorTls:
    def __init__(self, settings: TlsSettings) -> None:
        self._settings = settings

    def ssl_context(self):
        return self._settings.resolve_ssl_context()


# chave (PrivateKeyTypes) e certificado (x509.Certificate) vindos do cofre
client = (
    SmartTokenClientBuilder()
    .client_id("meu-client-id")
    .token_endpoint("https://auth.hubsaude.exemplo/token")
    .signing_strategy(strategy_factory.from_private_key(chave))
    .tls_context_provider(ProvedorTls(TlsSettings(client_certificate=certificado, client_private_key=chave)))
    .build()
)
```

### PEM com senha

Já implementado: `.private_key_pem(path, password=None)` no builder
delega a `strategy_factory.from_pem_file`, que carrega a chave privada
de um arquivo PEM (com ou sem senha). A senha é recebida como
`bytearray` (mutável) e é **zerada em memória** logo após o uso —
sucesso ou erro (`pem_loader.clear_password`) — para reduzir o tempo
em que o segredo permanece legível em heap dumps. O mesmo vale para a
senha do bundle PKCS#12 em `.client_key_store(path, password)`/
`from_pkcs12`/`load_pkcs12_key_and_certificate`. O PIN de
`from_pkcs11` continua `str`, deliberadamente: é usado uma única vez,
na própria chamada, para abrir a sessão PKCS#11, e nunca fica retido
num campo do builder entre chamadas (ao contrário da senha de
`.client_key_store()`) — não é uma lacuna pendente, é uma decisão de
escopo já fechada. Quando a chave vem de arquivo (`.private_key_pem(path)`),
o próprio conteúdo PEM lido do disco (que, se a chave não for
criptografada, é a chave privada em texto claro) também é mantido num
buffer mutável e zerado após o uso (`pem_loader.load_private_key`) — o
mesmo tratamento não se aplica a `from_pem_string`/`load_private_key_from_string`,
que recebem o conteúdo PEM já como `str` (imutável) do chamador: uma
`str` do Python não pode ser zerada em memória, então essa limitação é
inerente a expor o conteúdo PEM como texto (em vez de bytes mutáveis)
nesse ponto de entrada.

## Configuração avançada

Já disponível no builder:

### Contexto de Guia de Implementação (`hub_ctx`)

`.hub_context(ig, versao)` valida `ig` (`[a-z][a-z0-9-]{1,30}`) e
`versao` (SemVer completo `MAJOR.MINOR.PATCH`, sem pre-release) e
inclui o claim `hub_ctx` no `client_assertion` quando configurado.

### Identificador de chave (`kid`)

`.key_id(key_id)` inclui o claim `kid` no header do JWT
`client_assertion`.

### Descoberta automática do endpoint

`.fhir_base(url)` (mutuamente exclusivo com `.token_endpoint(url)`)
resolve o token endpoint via
`GET <fhir_base>/.well-known/smart-configuration`, uma única vez, na
construção do cliente.

### TLS/mTLS e `serverTrustAnchor`

Já implementado (`hubsaude_cliente.ssl_context_factory`). Por design
(`ports.py`), o cliente HTTP consome um `hubsaude_cliente.ports.TlsContextProvider`
— `Protocol` `@runtime_checkable` com um único método,
`ssl_context() -> ssl.SSLContext` — em vez de um `ssl.SSLContext` já
pronto direto; isso permite recriar o contexto sob demanda (ex.: em
resposta à rotação de certificados) em vez de fixá-lo para o ciclo de
vida inteiro do processo. Há três métodos de conveniência para
configurá-lo. O primeiro pode ser combinado com qualquer um dos outros
dois, e os dois últimos não podem ser usados juntos.

1. **`.server_trust_anchor(caminho_ou_certificado)`** — substitui o
   trust store padrão por um certificado específico (uso típico:
   homologação/simuladores locais). Sem isso, o cliente valida o
   servidor pelo trust store padrão do sistema
   (`ssl.SSLContext.load_default_certs`). A biblioteca não oferece
   nenhum modo "confiar em tudo" na API pública.
2. **`.certificate_pem(caminho)`** — combinado com `.private_key_pem()`,
   apresenta o certificado de cliente no handshake mTLS (o builder
   confere a consistência do par via
   `key_certificate_consistency.verify_strategy`, RF-15). Sem material
   de cliente, a conexão opera como TLS unidirecional, sem erro.
3. **`.client_key_store(caminho, senha)`** — mesmo efeito do item
   anterior, mas a partir de um bundle PKCS#12 único (também resolve a
   estratégia de assinatura, ver [PKCS#12 direto](#pkcs12-direto)).

Protocolo TLS configurável via `.tls_protocol(...)` (padrão `TLSv1.3`,
`defaults.DEFAULT_TLS_PROTOCOL`); `TLSv1.2` também é aceito. Efetivo com
qualquer um dos três caminhos acima, ou sozinho (mantendo o trust store
padrão do sistema) — mutuamente exclusivo com `.tls_context_provider(...)`,
assim como os demais.
`.tls_context_provider(...)` continua disponível para quem precisa de
uma implementação própria do Protocol (ex.: buscar o `SSLContext`
dinamicamente de um cofre a cada chamada) — é mutuamente exclusivo com
os três métodos de conveniência acima.

## Preparação de certificados PFX/P12 → PEM

Se preferir usar o material diretamente em PKCS#12, sem converter para
PEM, `.client_key_store(path, password)` já cobre tanto o lado de
assinatura quanto o de mTLS a partir do mesmo bundle (ver
[PKCS#12 direto](#pkcs12-direto) e [TLS/mTLS](#tlsmtls-e-servertrustanchor)) —
para esse caso, **não é necessário** converter nada, pule esta seção.

Quem prefere a estratégia via `.private_key_pem()`/`.certificate_pem()`
(dois arquivos PEM separados, em vez de um bundle único) precisa
extrair a chave privada e o certificado do arquivo `.pfx`/`.p12` uma
única vez, com OpenSSL:

```bash
# 1. Extrai a chave privada sem senha na saída (-nodes). Proteja o PEM
#    resultante com permissões de arquivo restritas, por exemplo chmod 600,
#    já que ele não tem senha própria.
openssl pkcs12 -in certificado.pfx -nodes -nocerts -out chave-privada.pem

# 2. Extrai o certificado de cliente (sem a cadeia de CAs).
openssl pkcs12 -in certificado.pfx -nokeys -clcerts -out certificado.pem
```

Ambos os comandos pedem a senha do `.pfx`/`.p12` interativamente
(`Enter Import Password:`). Para manter a chave protegida por senha no
PEM, omita `-nodes`. Nesse caso, informe a senha como `bytearray` ao
usar `.private_key_pem(path, password=bytearray(b"senha"))` (ver
[PEM com senha](#pem-com-senha)).

```python
from hubsaude_cliente.builder import SmartTokenClientBuilder

client = (
    SmartTokenClientBuilder()
    .client_id("meu-client-id")
    .token_endpoint("https://auth.hubsaude.exemplo/token")
    .private_key_pem("/caminho/para/chave-privada.pem")
    .certificate_pem("/caminho/para/certificado.pem")
    .build()
)
```

Confira que o par extraído é consistente antes de usar em produção —
o builder já faz essa checagem automaticamente (RF-15,
`key_certificate_consistency.verify_strategy`) e falha rápido
(`SmartTokenError: Chave privada não corresponde ao certificado`) se
os arquivos não corresponderem. Para conferir manualmente antes,
compare o *modulus* (RSA):

```bash
openssl x509 -noout -modulus -in certificado.pem | openssl md5
openssl rsa -noout -modulus -in chave-privada.pem | openssl md5
```

Os dois hashes devem ser idênticos. Para chaves EC, compare a chave
pública derivada (`openssl ec -pubout`) em vez do *modulus*.

## Teste com credenciais reais (pós-credenciamento)

Toda a suíte de testes desta biblioteca usa material criptográfico
**sintético** — chaves e certificados autoassinados gerados em memória
a cada execução (ver `tests/conftest.py`), nunca uma credencial real.
Essa é uma fronteira deliberada: a biblioteca (e os testes que a
acompanham) cobrem o *comportamento* do cliente; verificar se uma
credencial real específica (`client_id` + chave/certificado emitidos no
credenciamento) efetivamente funciona contra um HubSaúde de verdade é
responsabilidade de quem integra, feita uma vez, pontualmente, depois
do credenciamento.

Não há — e não está nos planos haver — uma ferramenta de linha de
comando própria desta biblioteca para esse teste pontual. Do lado Java,
esse papel é cumprido por uma ferramenta irmã e independente,
[`hubsaude-cliente-cli`](https://github.com/sesgo-ti/hubsaude-cliente-cli);
do lado Python, o caminho é escrever as poucas linhas de código abaixo
diretamente, usando a própria biblioteca:

```python
from hubsaude_cliente.builder import SmartTokenClientBuilder

client = (
    SmartTokenClientBuilder()
    .client_id("client-id-do-credenciamento")
    .fhir_base("https://hub-homolog.saude.go.gov.br/")  # ou .token_endpoint(...)
    .private_key_pem("/caminho/para/chave-privada-real.pem")
    .certificate_pem("/caminho/para/certificado-real.pem")
    .build()
)

resultado = client.obtain_token_response(scope="system/Patient.rs")
print("token obtido, expira em", resultado.expires_in, "segundos")
client.close()
```

Se preferir rodar isso já dentro do repositório (em vez de um script
avulso), a suíte de desenvolvimento tem uma categoria de teste pronta
para isso — marker `real_hub`, opt-in, documentado em
[`CONTRIBUTING.md`](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/CONTRIBUTING.md).

## Resiliência em produção

O cálculo do atraso de *backoff* exponencial entre tentativas está
implementado como colaborador interno
(`hubsaude_cliente.retry.compute_retry_delay_seconds`):
`1s × 2^(tentativa - 1)` — 1s, 2s, 4s, 8s... — sem *jitter* e sem teto
superior. Apenas falhas transitórias de rede/transporte (timeout de
conexão, timeout de requisição, recusa/queda de conexão TCP) são
tratadas como retriáveis (`error_classifier.py`); respostas HTTP
efetivamente recebidas — incluindo `429` e `5xx` — não sofrem retry
automático.

A orquestração completa está implementada em `client.SmartTokenClient`:
o laço é limitado por `max_retries` (padrão 3, configurável via
`.max_retries(n)` no builder), que conta **tentativas no total** e não
tentativas adicionais — com o padrão são 3 chamadas, separadas por
esperas de 1s e 2s. Esgotadas as tentativas, o erro final preserva a
causa original (`__cause__`).

Uma falha por rejeição de certificado de cliente (mTLS) é detectada
heuristicamente por
`error_classifier.is_likely_client_certificate_rejection`, que
distingue dois níveis de confiança:

- **alerta TLS explícito** (`unknown_ca`, `certificate_revoked`,
  `handshake_failure`, `bad_record_mac`...): rejeição confirmada, o
  retry é interrompido imediatamente;
- **conexão que cai sem alerta textual** (`ssl.SSLEOFError`, variante
  que builds de OpenSSL produzem sob TLS 1.3): sinal ambíguo, já que o
  mesmo texto também aparece em instabilidade de rede comum. Continua
  sendo tratado como retriável — e, se as tentativas se esgotarem com
  esse sinal na última falha, a mensagem final ganha uma dica sobre a
  possibilidade de rejeição de certificado.

A heurística é validada contra handshakes mTLS reais, em loopback, sob
TLS 1.2 e TLS 1.3 (`tests/test_error_classifier_real_mtls.py`), além
dos testes com exceções simuladas.

Ainda assim, combine qualquer chamada de rede feita pela sua aplicação
com um *circuit breaker* externo na camada de orquestração — está fora
do escopo do SDK por design.

## Correlação e observabilidade (`traceparent`)

O HubSaúde deriva a correlação de cada requisição exclusivamente do
contexto de trace W3C
([W3C Trace Context](https://www.w3.org/TR/trace-context/)); headers
como `X-Correlation-Id` enviados pelo cliente são ignorados.
`hubsaude_cliente.TraceContext` já implementa a geração desse contexto,
sem depender do SDK OpenTelemetry:

```python
from hubsaude_cliente import TraceContext

ctx = TraceContext.generate()
header_value = ctx.traceparent()  # "00-<trace-id>-<parent-id>-00"
```

- **trace-id**: 16 bytes aleatórios criptograficamente (32 caracteres
  hex minúsculos), nunca todo-zeros;
- **span-id** (parent-id): 8 bytes aleatórios criptograficamente (16
  caracteres hex minúsculos), nunca todo-zeros;
- **trace-flags**: sempre `00` (*not sampled*) — a biblioteca não
  grava spans, coerente com o W3C Trace Context §3.2.2.5.1.

`TraceContext` é imutável (`@dataclass(frozen=True)`) e valida o
formato na construção: `trace_id`/`span_id` fora do padrão (tamanho,
maiúsculas, todo-zeros) levantam `ValueError`.
`TraceContext.TRACEPARENT_HEADER` contém o nome do header
(`"traceparent"`).

O uso automático — gerar um novo contexto por requisição HTTP
(inclusive cada retry) e enviar o header — já está implementado em
`client.SmartTokenClient` e `discovery.SmartConfigurationDiscovery`;
`TraceContext` também está disponível para uso direto por quem precisa
gerá-lo manualmente.

## Troubleshooting

Erros específicos desta biblioteca chegam como `SmartTokenError` ou
`SigningError` (ver [Ciclo de vida, cache e
erros](#ciclo-de-vida-cache-e-erros)), sempre com a mensagem indicando
a causa e, quando aplicável, a causa original preservada em
`__cause__`. A tabela abaixo cobre os cenários mais comuns:

| Mensagem (trecho) | Causa provável | Solução |
|---|---|---|
| `Chave criptografada requer senha` | PEM da chave privada tem senha, mas `.private_key_pem(path)` foi chamado sem o parâmetro `password` | Informe a senha: `.private_key_pem(path, password=bytearray(b"..."))` |
| `Falha ao decriptar chave, verifique a senha fornecida` | Senha incorreta para uma chave PEM criptografada | Confirme a senha com quem gerou a chave; teste com `openssl rsa -check -in key.pem` |
| `formato de chave PEM inválido` | Arquivo não é uma chave privada PEM válida (ex.: é um certificado, ou está corrompido) | Confirme o conteúdo: `openssl pkey -in key.pem -noout -text`. PKCS#1 (`BEGIN RSA PRIVATE KEY`) e PKCS#8 (`BEGIN PRIVATE KEY`) são aceitos automaticamente, sem necessidade de conversão manual |
| `Chave RSA de N bits rejeitada` / `Chave EC com campo de N bits rejeitada` | Chave abaixo do tamanho mínimo aceito (RSA < 2048 bits, EC < P-256) | Gere uma chave maior: `openssl genrsa -out key.pem 2048` ou `openssl ecparam -name prime256v1 -genkey -noout -out key.pem` |
| `Certificado ainda não é válido` / `Certificado expirado` | Certificado (cliente ou `server_trust_anchor`) fora do período de validade (`notBefore`/`notAfter`) | Verifique as datas: `openssl x509 -noout -dates -in cert.pem`; emita/renove o certificado |
| `Chave privada não corresponde ao certificado: assinatura inválida` | `.private_key_pem()` + `.certificate_pem()` apontam para um par chave/certificado que não combina | Compare o *modulus* (RSA): `openssl x509 -noout -modulus -in cert.pem \| openssl md5` vs `openssl rsa -noout -modulus -in key.pem \| openssl md5`; para EC, compare a chave pública derivada |
| `Falha ao carregar PKCS#12 (senha incorreta ou arquivo inválido?)` | Senha errada para o bundle `.client_key_store()`/`from_pkcs12`, ou arquivo não é um PKCS#12 válido | Teste a senha isoladamente: `openssl pkcs12 -info -in bundle.p12 -noout -passin pass:SENHA` |
| `Falha ao abrir sessão PKCS#11 (PIN incorreto?)` | PIN incorreto para `strategy_factory.from_pkcs11`, ou o slot/token não está acessível | Confirme o PIN e o `token_label` com `pkcs11-tool --list-slots` (pacote `opensc`) |
| `Chave não encontrada no token PKCS#11` | `key_label` não corresponde a nenhum objeto de chave no token | Liste os objetos: `pkcs11-tool --list-objects --login --pin SEU_PIN` e confira o `key_label` exato |
| `Protocolo TLS não suportado` | `.tls_protocol(...)` recebeu um valor diferente de `TLSv1.2`/`TLSv1.3` | Use um dos dois valores suportados (`defaults.DEFAULT_TLS_PROTOCOL` é `TLSv1.3`) |
| `o certificado do servidor em ... não é confiável para este cliente` | CA do servidor não confiável pelo trust store em uso | Use `.server_trust_anchor(caminho)` em homologação ou com o simulador, ou consulte o [guia de troubleshooting TLS](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/docs/troubleshooting.md) para importar a CA no ambiente |
| `Falha ao obter token ... após N tentativa(s)` | Firewall, endpoint incorreto ou serviço indisponível. As falhas transitórias de rede já são repetidas automaticamente até `max_retries` | Verifique a conectividade e a URL de `.token_endpoint()` ou `.fhir_base()`. A exceção original do `httpx` fica em `__cause__` |
| `A senha deve ser bytearray` | Senha passada como `str` ou `bytes` | Use `bytearray(b"...")` ou `bytearray(senha, "utf-8")`. A senha precisa ser mutável para ser zerada em memória após o uso |

Para diagnóstico aprofundado de **confiança de certificado SSL/TLS**
(erros como *PKIX path building failed* / *SSL handshake failed*, com
detecção via OpenSSL, Python, Java, C# e Node.js), consulte o
[guia de troubleshooting TLS](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/docs/troubleshooting.md) já referenciado
acima.

## Build e testes

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest --cov=hubsaude_cliente --cov-report=term-missing --cov-fail-under=85
```

Ou, com `tox` (orquestra o mesmo fluxo, envlist padrão `py312, lint, security`):

```bash
tox
```

Os testes do caminho PKCS#11 (`tests/test_pkcs11_strategy_factory.py`
e o caso correspondente em `tests/test_builder.py`) são pulados
automaticamente quando o SoftHSM2 não está disponível no ambiente
(`tests/pkcs11_softhsm_helper.py` detecta e configura um token de
teste quando presente). Para exercitá-los, instale o SoftHSM2 do seu
sistema (ex.: pacote `softhsm2` no Debian/Ubuntu) antes de rodar a
suíte. O módulo `libsofthsm2.so` é procurado em caminhos usuais por
distribuição; se estiver em outro lugar, aponte-o com a variável
`SOFTHSM_LIB` (é o que o CI faz, descobrindo o caminho via
`dpkg -L libsofthsm2`).

### Testes de integração (simulador real)

Além da suíte padrão acima (unitária, roda sempre), há uma suíte de
integração real em `tests/test_smart_token_client_integration.py`:
sobe o `hubsaude-simulador` (servidor de autorização SMART Backend
Services simulado) como processo filho, fala mTLS real com ele e
exercita o `SmartTokenClient` ponta a ponta. Fica de
fora da execução padrão (`pytest`/`tox` sem seletor de marker roda com
`-m "not integration"`) — só é executada explicitamente com o marker
`integration` (ver comandos abaixo), e no workflow de release.

Pré-requisitos (ausentes, os testes ficam `SKIPPED`, não falham):

- Java 21+ no `PATH`;
- o JAR executável do `hubsaude-simulador`, localizado de
  uma das duas formas (a variável de ambiente tem precedência sobre o
  caminho de conveniência):

```bash
# opção 1 — variável de ambiente (específica de máquina, não versionar)
export HUBSAUDE_SIMULADOR_JAR=/caminho/para/hubsaude-simulador.jar
pytest -m integration -v

# opção 2 — caminho de conveniência: copie o JAR para .simulator/ na
# raiz do repositório (diretório já ignorado pelo .gitignore) e não
# precisa reexportar a variável em cada sessão de shell
mkdir -p .simulator && cp /caminho/para/hubsaude-simulador.jar .simulator/
pytest -m integration -v

# ou, com tox (usa a mesma resolução de caminho acima):
tox -e integration
```

O JAR é distribuído pela CLI `hubsaude` (mesma origem usada pelo
workflow de release), que resolve a versão por um manifesto assinado e
verifica o SHA-256 do download:

```bash
curl -fsSL https://raw.githubusercontent.com/sesgo-ti/hubsaude/main/install.sh | bash
hubsaude update --component simulador   # baixa só o JAR, não sobe o serviço
# → ~/.local/share/hubsaude/simulador/server/hubsaude-simulador-<versão>.jar
```

### Verificações de qualidade (ambientes `tox`)

| Ambiente `tox` | Ferramentas |
|---|---|
| `lint` | Ruff (lint), Black (`--check`), mypy (`--strict`) |
| `security` | pip-audit (`--strict`), Bandit |
| `archrules` | import-linter (`lint-imports`) |

Execute um ambiente isoladamente com `tox -e lint`, `tox -e security`
ou `tox -e archrules`. A única regra arquitetural definida até o
momento (`pyproject.toml`, `[tool.importlinter]`) proíbe que os módulos
de assinatura/criptografia (`algorithms`, `pem_loader`,
`private_key_signing_strategy`, `key_certificate_consistency`,
`strategy_factory`, `ssl_context_factory`, `pkcs11_signing_strategy`,
`tls_settings`, `settings`) dependam de `httpx`, preservando o
desacoplamento em relação ao cliente HTTP — como esses módulos não
formam um subpacote próprio (layout achatado, listados um a um no
contrato), qualquer módulo novo de assinatura/TLS precisa ser
adicionado manualmente a essa lista. Supressões do Bandit devem ser
inline (`# nosec <código> -- justificativa`); a lista global em
`pyproject.toml` (`[tool.bandit]`) fica reservada a casos amplos e
comprovadamente aceitáveis. Supressões do pip-audit ficam em
`pip-audit-suppressions.toml` (vazio no momento).

## Publicação de nova versão (release)

A release é disparada por uma tag `vMAJOR.MINOR.PATCH`
(`.github/workflows/release.yml`).

O empacotamento Python não injeta a versão a partir da tag: a versão
publicada é sempre a que está commitada em `pyproject.toml`
(`[project].version`). A tag apenas dispara o workflow, que valida
contra ela o `pyproject.toml`, a seção do [`CHANGELOG.md`](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/CHANGELOG.md)
e o badge de versão no topo deste README — falhando se qualquer um
divergir. Logo, primeiro o PR com os três atualizados, depois a tag:

```bash
git tag v0.2.0
git push origin v0.2.0
```

Só versão final: tags com sufixo de pré-release, dev ou local do
PEP 440 (`v1.2.0rc1`, `v1.2.0.dev1`, `v1.2.0+local`) são rejeitadas.

O workflow roda os mesmos portões do CI (`py312`, `lint`, `security`,
`archrules`) e, além deles, a **suíte de integração** (`integration`),
provisionando o JAR do `hubsaude-simulador` pela CLI `hubsaude` em
versão pinada. Tanto CI quanto release instalam o SoftHSM2; na release,
qualquer falha em obter SoftHSM2, CLI ou JAR aborta o processo com erro
explícito, em vez de deixar a suíte correspondente ser pulada
silenciosamente. Em seguida gera os artefatos, publica sdist e wheel no
PyPI e, só depois, cria a GitHub Release com eles e o SBOM:

| Ambiente `tox` | Saída | Conteúdo |
|---|---|---|
| `build` | `dist/` | sdist (`.tar.gz`) e wheel (`.whl`) |
| `sbom` | `sbom.json` | SBOM CycloneDX das dependências de runtime (inclui o extra `hsm`) |

Ambos são executáveis localmente (`tox -e build`, `tox -e sbom`).

A publicação no PyPI usa Trusted Publishing (OIDC), sem token em
secret, e roda no job `pypi` do `release.yml`, sob o environment
`pypi` do GitHub. Ela acontece antes da GitHub Release porque é
irreversível: uma versão enviada ao PyPI nunca pode ser reenviada com o
mesmo número (no máximo marcada como *yanked*).

## Referências

| Especificação | Descrição |
|---------------|-----------|
| [SMART Backend Services](https://hl7.org/fhir/smart-app-launch/backend-services.html) | Perfil HL7 FHIR para autenticação backend-to-backend |
| [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749) | OAuth 2.0 (`client_credentials`) |
| [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519) | JSON Web Token (JWT) |
| [RFC 7521](https://datatracker.ietf.org/doc/html/rfc7521) / [RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523) | Assertion Framework e JWT Bearer Assertion |

O contrato comportamental completo, requisito a requisito, está em
[`ESPECIFICACAO.md`](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/ESPECIFICACAO.md). O
[guia de integração enterprise](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/docs/integracao-enterprise.md) detalha
a recomendação de circuit breaker externo, a regra de "uma única
renovação após 401" e a convenção de métricas/trace — tudo fora do
escopo do próprio SDK por design.

## Licença e contribuição

Apache License 2.0 — ver [`LICENSE`](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/LICENSE).

- [`CONTRIBUTING.md`](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/CONTRIBUTING.md) — fluxo e DCO
- [`CODE_OF_CONDUCT.md`](https://github.com/sesgo-ti/hubsaude-cliente-python/blob/develop/CODE_OF_CONDUCT.md) — Contributor Covenant 2.1