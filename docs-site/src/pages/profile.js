import Link from "@docusaurus/Link";
import Layout from "@theme/Layout";

const projects = [
  {
    name: "CyberGuard Engine",
    description:
      "An educational, local-first network security project spanning a C++ simulator, Python services, browser dashboards, incident analysis, and optional local AI/ML tools.",
    url: "https://github.com/mudassir-93/CYBERGUARD-ENGINE",
  },
  {
    name: "OCI-Always-Free-VM",
    description:
      "A public project focused on automating the discovery and launch workflow for Oracle Cloud Always Free VM capacity.",
    url: "https://github.com/mudassir-93/OCI-Always-Free-VM",
  },
];

export default function Profile() {
  return (
    <Layout
      title="Developer profile"
      description="Public profile and selected GitHub projects for Mudassir Mazhar."
    >
      <main className="cg-profile">
        <p className="cg-eyebrow">Developer profile</p>
        <header className="cg-profile-header">
          <div className="cg-monogram" aria-hidden="true">MM</div>
          <div>
            <h1>Mudassir Mazhar</h1>
            <p>BSCS student at SHU · GitHub: mudassir-93</p>
            <div className="cg-actions">
              <a
                className="cg-button cg-button-primary"
                href="https://github.com/mudassir-93"
                rel="noreferrer"
                target="_blank"
              >
                View GitHub profile
              </a>
              <Link className="cg-button" to="/docs/architecture">
                Explore CyberGuard
              </Link>
            </div>
          </div>
        </header>

        <section aria-labelledby="projects-title" className="cg-profile-section">
          <div className="cg-section-heading">
            <h2 id="projects-title">Selected public projects</h2>
            <p>
              A small selection of repositories associated with the public
              GitHub account.
            </p>
          </div>
          <div className="cg-project-list">
            {projects.map((project) => (
              <article className="cg-project" key={project.name}>
                <h3>{project.name}</h3>
                <p>{project.description}</p>
                <a href={project.url} rel="noreferrer" target="_blank">
                  Open repository <span aria-hidden="true">↗</span>
                </a>
              </article>
            ))}
          </div>
        </section>

        <p className="cg-note">
          Profile details are limited to information verified from the public
          GitHub account and repository. No LinkedIn URL, awards, or other
          personal achievements were available in the supplied project context,
          so none are claimed here.
        </p>
      </main>
    </Layout>
  );
}
