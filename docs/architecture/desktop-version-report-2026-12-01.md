# CyberAudit OS — relatório de versão (1 de dezembro de 2026)

**Estado:** build desktop macOS validado no CI; ainda não pronto para distribuição pública. Este relatório descreve o commit de produto `6cfaa46c0ef758044470686a2bb3c6be39c6a7c7`, não uma release publicada.

- Branch: `codex/cyberaudit-desktop-first`.
- [PR #10](https://github.com/pixart-web/CyberAudit/pull/10): aberto em Draft, com base em `codex/real-product-commercial-readiness`, não em `main`.

## O que mudou

A interface BLACKSITE introduz navegação compacta, uma barra de contexto com organização e auditoria ativa, um dashboard ligado à API, uma área de triagem de findings com painel de inspeção e um grafo que mostra apenas relações devolvidas pela API. A atualização também abrange o login, o espaço de trabalho de auditorias e componentes partilhados. Não alterou a lógica de autenticação, os contratos da API, o backend ou o empacotamento Tauri.

## Evidência e limites

| Área                  | Resultado observado                                                                                                                                                                                                                                                                                                    | O que falta provar                                                                                                                                  |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| CI do commit avaliado | Oito checks aprovados: backend, frontend, desktop, migrations e secret scan no [security-ci](https://github.com/pixart-web/CyberAudit/actions/runs/44803272066); pacotes macOS ARM64 e x64 e compatibilidade do broker Windows no [desktop-native](https://github.com/pixart-web/CyberAudit/actions/runs/44803271849). | CI verde não equivale a uma instalação real num sistema limpo.                                                                                      |
| Interface             | Na validação local de BLACKSITE passaram 120 testes frontend; o build Next.js gerou 102 rotas. Login, dashboard, findings e grafo foram verificados em WebKit contra a API local.                                                                                                                                      | Confirmar o mesmo percurso na aplicação instalada a partir do DMG desta versão.                                                                     |
| Runtime macOS         | Na [validação D14](desktop-macos-readiness-d14.md), um build anterior correu num Mac Apple Silicon de desenvolvimento com PostgreSQL, Valkey, API, worker e frontend locais. Foram exercitados login, cliente, auditoria, ativo e registo de atividade.                                                                | Primeiro arranque e percurso completo num macOS limpo, separadamente em ARM64 e Intel; assinatura Developer ID e notarização antes da distribuição. |
| Windows x64           | Passou o teste de compatibilidade do broker no CI.                                                                                                                                                                                                                                                                     | Empacotar o runtime integral, produzir o instalador e validar a instalação e o primeiro arranque num Windows limpo.                                 |
| Backup e restauro     | O D14 validou o restauro na mesma instalação e a rejeição de um backup corrompido.                                                                                                                                                                                                                                     | Recuperação noutra máquina ou após perda das credenciais do sistema operativo.                                                                      |

## Disponibilidade do DMG

Os artefactos do run nativo acima já não estão disponíveis no GitHub Actions. Existe uma cópia local de `CyberAudit OS_0.1.0_aarch64.dmg`, com 215 699 083 bytes; `hdiutil verify` confirmou a integridade da imagem em 1 de dezembro de 2026. SHA‑256 calculado localmente: `28309e4bc04cb8285d6d4c4e320ca4c0bcb134f2e7ff1bcb4af713fa75c5ef22`. O manifesto original não estava disponível para nova comparação; a verificação local não prova a proveniência do pacote, nem substitui assinatura, notarização ou um teste de instalação. O DMG não faz parte deste commit.

## Próximo passo recomendado

Validar o DMG ARM64 numa instalação macOS limpa, sem ferramentas de desenvolvimento: abrir pelo Finder, criar o administrador pelo primeiro arranque, autenticar, criar uma auditoria e um ativo, gerar um relatório e confirmar que os dados persistem após sair e reabrir sem Internet. Registar o SHA‑256, a versão do sistema e o resultado de cada passo. Tratar os testes Intel, o instalador Windows e a recuperação entre máquinas como validações separadas.

Este relatório consultou o Git e os resultados existentes do GitHub e verificou a imagem local. Não voltou a executar a suite de testes, não instalou a aplicação e não efetuou merge ou release.
