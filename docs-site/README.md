# CyberGuard documentation site

The Docusaurus site lives in this directory and renders the canonical Markdown
pages from the repository's `docs/` directory. This keeps project documentation
in one place rather than maintaining a second copy.

## Run locally

```powershell
Set-Location .\docs-site
npm install
npm run start
```

The development server prints its local URL when ready.

## Build and preview

```powershell
npm run build
npm run serve
```

The production output is written to this directory's ignored `build/` folder.
It is a static documentation site; the CyberGuard Python API is not required
to build or serve these pages.

The site is configured for local use. Before publishing it at another origin
or under a URL prefix, update `url` and `baseUrl` in `docusaurus.config.js`.
