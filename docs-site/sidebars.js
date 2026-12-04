const sidebars = {
  docsSidebar: [
    {
      type: "category",
      label: "Start here",
      items: [
        "getting-started",
        "feature-guide",
        "architecture",
        "developer-workflows",
        "development-process",
        "WINDOWS_SETUP",
      ],
    },
    {
      type: "category",
      label: "Features and workflows",
      items: [
        "INCIDENT_MANAGEMENT",
        "TRAFFIC_DETECTION",
        "GRAPH_ANALYSIS",
        "THREAT_INTELLIGENCE",
        "LIVE_MONITORING",
        "FLOW_SCHEMA",
        "ML_EVALUATION",
        "AI_ANALYST_RAG",
        "LOCAL_AI_ANALYST",
        "SETTINGS",
      ],
    },
    {
      type: "category",
      label: "Computer science",
      items: ["oop", "academic/discrete-structures"],
    },
    {
      type: "category",
      label: "Project records",
      collapsed: true,
      items: [
        "PROJECT_STATUS",
        "ORCHESTRATION",
        "BASELINE_AUDIT",
        "PROJECT_BASELINE",
        "RELEASE_READINESS",
        "UPGRADE_PLAN",
      ],
    },
    "index",
  ],
};

module.exports = sidebars;
