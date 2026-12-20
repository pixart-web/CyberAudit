# Aceitação do CyberAudit OS desktop

## Antes de testar

Usar o DMG correspondente ao commit que se pretende testar. Confirmar o SHA-256
com o manifesto do build e a arquitetura do executável. Um artefacto ad-hoc e
não notarizado serve para avaliação interna, não para distribuição pública. Não
alterar as políticas do Gatekeeper para realizar este teste.

Usar uma conta macOS isolada ou uma VM limpa. Não apagar dados nem credenciais
de uma instalação existente para simular o primeiro arranque.

## Percurso manual Apple Silicon

1. Abrir o DMG no Finder, copiar a aplicação e abri-la. Confirmar que arranca sem Docker ou runtimes externos.
2. No primeiro arranque, criar a organização e o administrador. Entrar com a conta criada; não utilizar credenciais de produção.
3. Criar um cliente fictício, uma auditoria de laboratório, um ativo local e um âmbito restrito. Confirmar que um alvo fora do âmbito é recusado.
4. Executar três jobs consecutivos de inventário com origem nos dados da plataforma. Confirmar que os três terminam sem reiniciar a aplicação.
5. Gerar um relatório técnico, abrir o PDF e confirmar que os findings e as evidências de demonstração são identificados como simulados. A distribuição de severidade não deve incluir findings simulados.
6. Sair da aplicação, desligar a ligação externa e reabrir. Confirmar que o cliente, a auditoria, o ativo, os jobs e o relatório continuam acessíveis.
7. Registar commit, SHA-256, versão do macOS e resultado de cada passo. Não incluir passwords, tokens ou conteúdo real no registo.

## O que a gate nativa comprova

O workflow `desktop-native` usa as `Resources` do bundle compilado e dados
temporários. Exercita inicialização, login, CRUD, três jobs passivos no mesmo
worker, exportação PDF, isolamento entre organizações, paragem e persistência
após reiniciar. Este teste do runtime não abre o Finder, não usa a Keychain do
utilizador e não substitui o percurso GUI nem a verificação de Gatekeeper.

## Verificações separadas antes de distribuir

| Área | Evidência ainda necessária |
| --- | --- |
| macOS | Percurso GUI em instalações limpas Apple Silicon e Intel, assinatura Developer ID e notarização. |
| Windows | Instalador com runtime integral e validação nativa numa máquina limpa; a compatibilidade do broker não certifica o instalador. |
| Recuperação | Restauro noutra máquina e após perda das credenciais do sistema operativo. O restauro na mesma instalação não prova portabilidade. |
| Produção | Identidade, HA/DR, proveniência e avaliação independente conforme [a checklist de prontidão](../operations/production-readiness-checklist.md). |

Esta aceitação não autoriza merge, publicação ou lançamento de produção.
