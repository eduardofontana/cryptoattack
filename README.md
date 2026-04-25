# CRYPTOATTACK

**Break the hash. Understand the system.**

CRYPTOATTACK é um simulador de ataques criptográficos em linha de comando, criado para educação em segurança ofensiva, laboratórios de pentest autorizados e demonstrações técnicas sobre senhas fracas e hashes sem proteção adequada.

> Este projeto não foi criado para acesso não autorizado. Use somente em ambientes próprios, laboratórios, CTFs ou auditorias com permissão explícita.

## Objetivo

Mostrar, de forma visual e tecnicamente correta, como ataques de força bruta, dicionário e tabelas precomputadas podem recuperar senhas quando políticas fracas, ausência de salt ou escolhas previsíveis reduzem o espaço de busca.

## Recursos

- Suporte a MD5, SHA1 e SHA256 via `hashlib`
- Detecção automática básica do tipo de hash
- Ataque de força bruta com tamanho mínimo, máximo e charset configurável
- Ataque de dicionário usando wordlists locais
- Rainbow table simplificada em JSON
- Multithreading para acelerar simulações
- Estatisticas em tempo real: tentativas, hashes por segundo, tempo decorrido e ETA
- Interface hacker-style com `rich`, banner ASCII, paineis e barra de progresso
- Modo educacional com `[INFO]`, `[WHY]` e `[RISK]` em cada ataque
- Testes automatizados para hashes, detecção, ataques e limite básico de performance

## Instalação

Requisitos:

- Python 3.11+
- Ambiente virtual recomendado

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Uso Rapido

Gerar um hash:

```bash
python run.py hash secret -a sha256
```

Detectar o tipo de hash:

```bash
python run.py detect 2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b
```

Ataque de dicionario:

```bash
python run.py dict 2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b -w wordlists/common.txt
```

Ataque de força bruta numérico:

```bash
python run.py brute c20ad4d76fe97759aa27a0c99bff6710 --min-length 1 --max-length 2 --charset numeric
```

Construir uma rainbow table simplificada:

```bash
python run.py rainbow build -w wordlists/common.txt -a sha256 -o tables/common-sha256.json
```

Consultar uma rainbow table:

```bash
python run.py rainbow lookup 2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b -T tables/common-sha256.json
```

## Ataques Simulados

### Forca Bruta

Gera todas as combinações possíveis dentro de um charset e intervalo de tamanho. Funciona quando o espaço de busca é pequeno, por exemplo senhas curtas ou apenas numéricas.

Risco demonstrado: senhas curtas podem ser quebradas mesmo sem conhecimento prévio sobre o usuário.

### Dicionario

Carrega uma wordlist e compara o hash de cada palavra com o hash alvo. É eficiente contra senhas comuns, reutilizadas ou previsíveis.

Risco demonstrado: políticas fracas permitem que senhas populares sejam descobertas rapidamente.

### Rainbow Table Simplificada

Precomputa um mapeamento `hash -> senha` e faz consultas instantâneas depois. Esta versão é propositalmente simples para fins didáticos.

Risco demonstrado: hashes sem salt permitem reutilização de tabelas precomputadas.

## Screenshots

Placeholder:

```text
[ SCREENSHOT: Banner CRYPTOATTACK + progresso do ataque ]
[ SCREENSHOT: Resultado encontrado + estatisticas ]
```

## Testes

```bash
pytest
```

## Estrutura

```text
cryptoattack/
  core/
    brute.py
    dictionary.py
    rainbow.py
    hash_utils.py
    stats.py
  cli/
    main.py
    commands.py
  config/
    settings.py
wordlists/
  common.txt
tests/
  test_hash.py
requirements.txt
README.md
run.py
```

## Disclaimer

CRYPTOATTACK é uma ferramenta educacional. Não use contra sistemas, contas, hashes, bancos de dados ou ambientes sem autorização formal. O objetivo é ensinar defesa, conscientização e validação de controles como senhas fortes, salts únicos, KDFs modernos e políticas de segurança adequadas.
