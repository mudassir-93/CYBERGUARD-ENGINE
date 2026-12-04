const config = {
  title: "CyberGuard",
  tagline: "A local-first educational network security simulator and analyst workspace",
  favicon: "img/cyberguard-mark.svg",
  url: "http://localhost:3000",
  baseUrl: "/",
  organizationName: "mudassir-93",
  projectName: "CYBERGUARD-ENGINE",
  onBrokenLinks: "throw",
  markdown: {
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: "warn",
    },
  },
  presets: [
    [
      "@docusaurus/preset-classic",
      {
        docs: {
          path: "../docs",
          routeBasePath: "docs",
          sidebarPath: "./sidebars.js",
        },
        blog: false,
        theme: {
          customCss: "./src/css/custom.css",
        },
      },
    ],
  ],
  themes: ["@docusaurus/theme-mermaid"],
  themeConfig: {
    colorMode: {
      defaultMode: "dark",
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: "CyberGuard",
      items: [
        {
          type: "docSidebar",
          sidebarId: "docsSidebar",
          position: "left",
          label: "Documentation",
        },
        { to: "/profile", label: "Developer", position: "left" },
        {
          href: "https://github.com/mudassir-93/CYBERGUARD-ENGINE",
          label: "GitHub",
          position: "right",
        },
      ],
    },
    footer: {
      style: "dark",
      links: [
        {
          title: "Explore",
          items: [
            { label: "Getting started", to: "/docs/getting-started" },
            { label: "Architecture", to: "/docs/architecture" },
            { label: "Computer science", to: "/docs/academic/discrete-structures" },
          ],
        },
        {
          title: "Project",
          items: [
            {
              label: "GitHub repository",
              href: "https://github.com/mudassir-93/CYBERGUARD-ENGINE",
            },
            { label: "Developer profile", to: "/profile" },
          ],
        },
      ],
      copyright: "CyberGuard Engine — educational documentation",
    },
  },
};

module.exports = config;
