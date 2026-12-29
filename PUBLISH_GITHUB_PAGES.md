# NoctisTrace website — GitHub Pages

Site estático profissional em HTML, CSS e JavaScript, sem dependências externas.

## Publicação recomendada

1. Extraia este ZIP **na raiz** do repositório NoctisTrace. Mantenha as pastas `website/` e `.github/workflows/`. Apenas o novo workflow `pages.yml` será acrescentado: os arquivos existentes da aplicação, a documentação técnica e o workflow de testes não são substituídos.
2. No GitHub, abra **Settings → Pages → Build and deployment → Source** e selecione **GitHub Actions**. Se houver outro workflow de publicação, mantenha apenas um para evitar deploys concorrentes.
3. Faça commit e push:

   ~~~bash
   git add website .github/workflows/pages.yml
   git commit -m "Add NoctisTrace GitHub Pages website"
   git push origin main
   ~~~

4. Abra **Actions → Deploy NoctisTrace Website** e acompanhe o deployment. Também é possível executá-lo manualmente usando **Run workflow** na branch main.
5. Depois do deployment bem-sucedido, o site estará disponível em:
   **https://kr4k0w.github.io/NoctisTrace/**

GitHub Pages docs: https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site

## Teste local

Na raiz do repositório, execute:

~~~bash
python3 -m http.server 8000 --directory website
~~~

Acesse http://localhost:8000/ no navegador. A página também pode ser aberta diretamente pelo arquivo `website/index.html`.

## Manutenção

- `website/index.html`: estrutura, conteúdo em inglês, metadados SEO e links.
- `website/style.css`: design responsivo, identidade visual e componentes.
- `website/main.js`: tradução PT-BR, abas de screenshots, seleção de distro e botões de cópia.
- `website/assets/`: logo e screenshots reais do projeto v1.1.0, extraídos do pacote disponibilizado pelo autor.
- `.github/workflows/pages.yml`: publicação apenas da pasta website; não interfere no workflow de testes.

A página descreve as capacidades documentadas da v1.2.0 e indica que as capturas disponíveis são da v1.1.0. Ao atualizar os screenshots, substitua os arquivos e revise os rótulos de versão, as legendas, os textos alternativos e a referência Open Graph. Os números da validação correspondem ao TEST_RESULTS.md do pacote v1.2.0 fornecido pelo autor, não a uma certificação de segurança ou resultado de CI atual. Atualize esses valores quando novos testes estiverem documentados.

O idioma padrão é inglês, com alternativa PT-BR. A preferência de idioma é armazenada localmente no navegador. Nenhum serviço externo é carregado para exibir ou interagir com o site.
