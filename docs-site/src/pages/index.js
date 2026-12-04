import Link from "@docusaurus/Link";
import Layout from "@theme/Layout";

export default function Home() {
  return (
    <Layout
      title="CyberGuard documentation"
      description="Architecture, implementation, workflows, and computer science foundations for CyberGuard Engine."
    >
      <main className="cg-home">
        <section className="cg-hero" aria-labelledby="home-title">
          <div>
            <p className="cg-eyebrow">CyberGuard Engine · technical documentation</p>
            <h1 id="home-title">Understand the system behind the signal.</h1>
            <p className="cg-lede">
              A source-grounded guide to CyberGuard’s educational network
              simulator, local incident workspace, optional telemetry tools,
              architecture, and the discrete mathematics implemented in code.
            </p>
            <nav className="cg-actions" aria-label="Documentation shortcuts">
              <Link className="cg-button cg-button-primary" to="/docs/getting-started">
                Get started
              </Link>
              <Link className="cg-button" to="/docs/architecture">
                Explore architecture
              </Link>
            </nav>
          </div>
          <div className="cg-map" role="img" aria-label="Abstract diagram of connected simulated network nodes">
            <span className="cg-node cg-node-a">HOST</span>
            <span className="cg-node cg-node-b">HOST</span>
            <span className="cg-node cg-node-c">HOST</span>
            <span className="cg-node cg-node-d">HOST</span>
            <span className="cg-node cg-node-center">FW</span>
          </div>
        </section>

        <section className="cg-section" aria-labelledby="explore-title">
          <div className="cg-section-heading">
            <h2 id="explore-title">A guide for builders and reviewers</h2>
            <p>
              Follow the project from a first local run to the algorithms,
              interfaces, and operating limits behind each feature.
            </p>
          </div>
          <div className="cg-card-grid">
            <Link className="cg-card" to="/docs/feature-guide">
              <h3>Explore the system</h3>
              <p>
                See what the C++ engine, Python services, React dashboard,
                knowledge tools, and analysis modules actually do.
              </p>
            </Link>
            <Link className="cg-card" to="/docs/developer-workflows">
              <h3>Run and verify</h3>
              <p>
                Use the documented Windows and local-development workflows,
                from backend startup to tests and dashboard builds.
              </p>
            </Link>
            <Link className="cg-card" to="/docs/academic/discrete-structures">
              <h3>Study the implementation</h3>
              <p>
                Connect graph theory, sets, predicates, finite-state machines,
                and trees to the Python code and its tests.
              </p>
            </Link>
          </div>
        </section>

        <section className="cg-section" aria-labelledby="scope-title">
          <div className="cg-section-heading">
            <h2 id="scope-title">Read the boundaries, not just the features</h2>
            <p>
              CyberGuard is an educational and local-first project. Its
              documentation distinguishes simulation, passive observation,
              and experimental analysis.
            </p>
          </div>
          <div className="cg-boundary">
            <div>
              <h3>Simulation is not live traffic</h3>
              <p>
                The native C++ engine and Python topology simulator use
                in-memory modeled packets. The optional sensor is a separate,
                explicitly started passive capture path.
              </p>
            </div>
            <div>
              <h3>Signals are not verdicts</h3>
              <p>
                Starter rules, exact-match indicators, anomaly scores, and
                local AI explanations provide context. They do not prove
                compromise or trigger automated blocking.
              </p>
            </div>
          </div>
        </section>
      </main>
    </Layout>
  );
}
