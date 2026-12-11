# jarosVMan

Manual-map DLL (LoadLibrary/manual-map) para Windows x64, com launcher interativo estilizado.

**criado por ManjarosV**

## Componentes

| Arquivo | Descrição |
|---|---|
| `src/launcher.cpp` | Launcher interativo (console roxo, picker nativo do Windows, config persistente) |
| `src/main.cpp` | CLI clássica (`--dll`, `--pid`, `--name`, `--launch`, ...) |
| `src/manual_map.cpp` / `.hpp` | Manual mapper x64: seções, relocations, imports, delay imports, TLS callbacks, SEH (`.pdata`) |
| `src/syscalls.hpp` | Resolução dinâmica de syscalls (direct/indirect) |
| `src/nt_min.hpp` | Definições NT mínimas |
| `src/ac_bypass.cpp` / `.h` | Limpeza de driver/serviço (bypass de AC ring0) |
| `src/early_suspend_inject.hpp` | `CreateProcessW(CREATE_SUSPENDED)` → `LoadLibraryW` remoto → `ResumeThread` |
| `src/early_attach.hpp` | Early attach: espera o PID nascer e injeta na janela pré-AC |
| `kd/` | Kernel driver mapper (kdmapper-style, Intel driver vulnerável + PE mapping) |

## Build

Pré-requisitos: Visual Studio 2022 Build Tools (MSVC x64), Windows SDK.

```bat
build.bat
```

Saídas:

```
build\jarosVMan.exe        (launcher interativo)
build\jarosVMan_cli.exe    (CLI)
```

## Uso — Launcher

Duplo clique em `jarosVMan.exe`.

**Primeira execução:** abre o seletor de arquivos do Windows e pede, em ordem:

1. Caminho do `.exe` do jogo
2. Caminho da `.dll` a injetar

Salva e injeta. **Uma vez por PC/usuário** — nas próximas execuções os caminhos salvos são reutilizados.

**Config persistente:** `%APPDATA%\jarosVMan\launcher_config.txt`

```
game=C:\caminho\jogo.exe
dll=C:\caminho\mod.dll
```

**Execuções seguintes:** menu interativo

```
[1] Injetar agora (usar salvos)
[2] Trocar DLL        (abre seletor)
[3] Trocar EXE do jogo (abre seletor)
[4] Trocar DLL e EXE  (abre seletor)
[5] Resetar tudo
```

Escolha por número + Enter. Sem flags.

**Troca rápida:** arraste uma `.dll` sobre `jarosVMan.exe` — injeta essa DLL e a salva como padrão.

## Uso — CLI

```bat
jarosVMan_cli.exe --dll "C:\mod.dll" --name GenshinImpact.exe
jarosVMan_cli.exe --dll "C:\mod.dll" --launch "C:\game\game.exe" --wait-module UnityPlayer.dll
jarosVMan_cli.exe --dll "C:\mod.dll" --pid 1234 --random-base
```

Flags: `--pid`, `--name`, `--launch`, `--args`, `--workdir`, `--wait-module`, `--inject-delay`, `--timeout`, `--no-wipe-headers`, `--no-scrub-sections`, `--no-seh`, `--no-tls`, `--random-base`.

## Fluxo de injeção

### Modo suspend (padrão do launcher)

```
CreateProcessW(CREATE_SUSPENDED)
  -> VirtualAllocEx(dll path)
  -> WriteProcessMemory
  -> CreateRemoteThread(LoadLibraryW)
  -> WaitForSingleObject
  -> ResumeThread
```

### Modo manual map

```
OpenProcess
  -> NtAllocateVirtualMemory (random base opcional)
  -> map sections + relocations + imports + delay imports + TLS
  -> RtlAddFunctionTable (SEH .pdata)
  -> DllMain(DLL_PROCESS_ATTACH)
  -> wipe headers / scrub section names
```

## Estrutura

```
src/
  launcher.cpp
  main.cpp
  manual_map.cpp
  manual_map.hpp
  syscalls.hpp
  nt_min.hpp
  ac_bypass.cpp
  ac_bypass.h
  early_attach.hpp
  early_suspend_inject.hpp
kd/
  intel_driver.cpp
  kdmapper.cpp
  main.cpp
  portable_executable.cpp
  service.cpp
  utils.cpp
  include/
    intel_driver.hpp
    intel_driver_resource.hpp
    nt.hpp
    portable_executable.hpp
    service.hpp
    utils.hpp
build.bat
```
@'
# jarosVMan

Manual-map DLL loader para **Genshin Impact** (Windows x64), com launcher interativo estilizado.

> **Compatibilidade:** este projeto foi feito e testado para **Genshin Impact** somente.  
> **Não há suporte/garantia para outros jogos.**

## O que é

- `jarosVMan.exe` (launcher): seleciona o `.exe` do jogo e a `.dll`, salva a configuração (1x por PC/usuário) e injeta.
- `jarosVMan_cli.exe` (CLI): manual-map por PID/nome/processo, com opções de timing/patch.

## Estrutura

```text
jarosVMan/
  src/                 # launcher + mapper + bypass
  kd/                  # driver/service utils (kdmapper-based)
  dlls/
    genshin/           # coloque aqui suas DLLs para Genshin Impact
  build.bat
  README.md
