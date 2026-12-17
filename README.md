# Dashboard Gerencial 2027 — SUFIS / CREA-MA

Aplicação web local (`localhost` / rede interna) da **Superintendência de Fiscalização (SUFIS) do CREA-MA** para gestão de Calendarização Mensal, Itinerâncias, Ações de Fiscalização, Gestão de Pessoas e emissão de Solicitações de Diárias (`.docx`).

## Recursos principais
- **Tela Inicial com 4 módulos**:
  1. **Calendário Mensal** (Apresentação do Mês em Grade / Linha do Tempo + Feriados MA 2027)
  2. **Itinerâncias** (Itinerâncias Programadas, Itinerâncias com Alerta e Gerador oficial de Solicitação de Diárias `.docx`)
  3. **Ações de Fiscalização** (Ações Quantificadas, Ações Mapeadas editáveis e Visão Anual)
  4. **Gestão de Pessoas** (Matriz Semanal e Programação por Servidor com Forças Tarefas, Itinerâncias, Intercâmbios e Férias 2027)
- **Controle de acesso (Visualização vs. Edição)**:
  - **Qualquer pessoa** pode visualizar todas as telas de consulta (sem login).
  - **Edição, acréscimos, exclusões, importação/restauração e Solicitação de Diárias (.docx)** exigem autenticação com usuário e senha validada no servidor.
- **Proteção LGPD**:
  - CPF, chave PIX, telefone, e-mail e matrícula ficam criptografados em `data/sensitive_people.enc.json` (**AES-256-GCM**) e nunca são expostos no HTML público nem na API pública.
  - Credenciais (`config/auth.json`) e histórico de diárias (`data/diarias_log.json`) são ignorados pelo `.gitignore`.

## Como executar em `localhost` (Windows / macOS / Linux)
Pré-requisito: **Node.js 18+** (sem necessidade de instalar pacotes `npm`).

1. Clone ou baixe o repositório.
2. Na primeira vez em um novo computador, configure o usuário e senha de edição:
   ```bash
   node setup_user.js
   ```
   *(Informe a mesma senha cadastrada na criptografia dos dados sensíveis para liberar PIX/CPF no gerador de diárias.)*
3. Inicie o servidor local:
   - No Windows: dê um duplo clique em **`Iniciar_Servidor.bat`**
   - Ou pelo terminal:
     ```bash
     npm start
     ```
4. Acesse no navegador: **`http://localhost:3000`**

## Persistência de dados
- Todas as alterações feitas por um usuário autenticado são gravadas diretamente em **`data/dashboard_data.json`** no servidor local, ficando imediatamente visíveis para todos que acessam o endereço.
- O histórico de diárias emitidas é salvo em **`data/diarias_log.json`** (acessível apenas mediante login).

## Alterar usuário ou senha
```bash
npm run setup-user
```
*(Informe a senha anterior quando solicitado para recriptografar `data/sensitive_people.enc.json` automaticamente.)*
