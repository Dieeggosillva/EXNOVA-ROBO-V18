# Exnova Robô V18 — Central de Sinais 18.4.0

## O que esta primeira versão faz
- Conecta ao feed público de ticks da Deriv via WebSocket.
- Permite escolher um ativo por vez.
- Calcula uma pontuação técnica heurística e só libera sinal a partir de 90/100.
- Libera no máximo um sinal por busca armada.
- Pausa a busca depois do sinal.
- Não compra contratos, não usa Gale e não solicita token para ler cotações.

## O que ainda NÃO faz
- Não detecta automaticamente WIN/LOSS de uma operação manual. Essa função exige autenticação Deriv e testes para correlacionar corretamente o contrato aberto pelo usuário.
- Não preserva o login, cadastro, painel administrativo ou banco de dados da aplicação antiga. Esta é uma versão independente de scanner, criada sem sobrescrever o projeto anterior.
- A pontuação 90/100 não é uma probabilidade de 90% de vitória nem garantia de resultado.

## Executar localmente
Requer Node.js 18 ou superior.
1. Extraia o ZIP.
2. Abra um terminal dentro da pasta.
3. Execute `npm start`.
4. Abra `http://localhost:3000`.

## Publicar
O serviço é um servidor Node simples. Configure o comando de início como `npm start`.
