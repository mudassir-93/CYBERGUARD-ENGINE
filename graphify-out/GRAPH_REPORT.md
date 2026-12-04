# Graph Report - repo  (2026-12-04)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 1765 nodes · 3718 edges · 85 communities (64 shown, 21 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 335 edges (avg confidence: 0.88)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `ef34b574`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Community 0
- Community 1
- Community 2
- Community 3
- Community 4
- Community 5
- Community 6
- Community 7
- Community 8
- Community 9
- Community 10
- Community 11
- Community 12
- Community 13
- Community 14
- Community 15
- Community 17
- Community 18
- Community 19
- Community 20
- Community 21
- Community 22
- Community 24
- Community 25
- Community 26
- Community 27
- Community 28
- Community 29
- Community 30
- Community 31
- Community 32
- Community 33
- Community 34
- Community 35
- Community 36
- Community 37
- Community 38
- Community 39
- Community 40
- Community 41
- Community 42
- Community 43
- Community 44
- Community 45
- Community 46
- Community 47
- Community 48
- Community 50
- Community 51
- Community 52
- Community 53
- Community 54
- Community 55
- Community 56
- Community 57
- Community 58
- Community 59
- Community 60
- Community 61
- Community 62
- Community 63
- Community 64
- Community 65
- Community 66
- Community 67
- Community 68
- Community 69
- Community 70
- Community 71
- Community 72
- Community 73
- Community 74
- Community 75
- Community 76
- Community 77
- Community 78
- Community 79
- Community 80
- Community 81
- Community 82

## God Nodes (most connected - your core abstractions)
1. `IncidentStore` - 52 edges
2. `Packet` - 51 edges
3. `IncidentApiTests` - 49 edges
4. `CyberGuardApplication` - 48 edges
5. `Network` - 44 edges
6. `VectorStore` - 37 edges
7. `NetworkFlow` - 32 edges
8. `Firewall` - 31 edges
9. `Router` - 31 edges
10. `Chunk` - 30 edges

## Surprising Connections (you probably didn't know these)
- `Network::routePacket()` --references--> `FlowManager`  [INFERRED]
  src/core/Network.cpp → include/core/FlowManager.hpp
- `TEST()` --references--> `FlowManager`  [INFERRED]
  tests/FlowTests.cpp → include/core/FlowManager.hpp
- `main()` --references--> `Network`  [INFERRED]
  src/main.cpp → include/core/Network.hpp
- `TEST()` --references--> `Network`  [INFERRED]
  tests/DetectionTests.cpp → include/core/Network.hpp
- `main()` --references--> `Network`  [INFERRED]
  tests/SmokeTest.cpp → include/core/Network.hpp

## Import Cycles
- None detected.

## Communities (85 total, 21 thin omitted)

### Community 0 - "Community 0"
Cohesion: 0.06
Nodes (15): IncidentStore, _ip(), normalize_detection(), _timestamp(), utc_now(), find_executable(), ingest_jsonl(), run_simulation() (+7 more)

### Community 1 - "Community 1"
Cohesion: 0.05
Nodes (28): Firewall, packetsAllowed_, packetsBlocked_, packetsInspected_, rules_, FirewallAction, ALLOW, BLOCK (+20 more)

### Community 2 - "Community 2"
Cohesion: 0.05
Nodes (21): Network, devices_, flowManager_, statistics_, NetworkStatistics, packetsBlocked, packetsCreated, packetsDelivered (+13 more)

### Community 3 - "Community 3"
Cohesion: 0.06
Nodes (23): lucide-react@^1.85.0, AiAnalystScreen(), IncidentsScreen(), LiveMonitoringScreen(), OverviewScreen(), SimulatorScreen(), SystemHealthScreen(), ThreatIntelScreen() (+15 more)

### Community 5 - "Community 5"
Cohesion: 0.06
Nodes (41): dependencies, clsx@^2.1.1, @radix-ui/react-dialog@^1.3.1, @radix-ui/react-dropdown-menu@^2.2.1, @radix-ui/react-label@^2.1.17, @radix-ui/react-separator@^1.2.0, @radix-ui/react-switch@^1.4.1, @radix-ui/react-tabs@^1.2.1 (+33 more)

### Community 6 - "Community 6"
Cohesion: 0.09
Nodes (5): CyberGuardCLI, main(), create_server(), CyberGuardCLITests, FakeSimulationBridge

### Community 7 - "Community 7"
Cohesion: 0.10
Nodes (10): anomalyDashboard, AnomalyDashboardController, incidentDashboard, IncidentDashboardController, liveMonitor, LiveMonitorController, networkSimulator, NetworkSimulatorController (+2 more)

### Community 9 - "Community 9"
Cohesion: 0.13
Nodes (16): backendConfiguration(), checkLoginRateLimit(), constantTimeEqual(), cookieHeader(), getAuthConfiguration(), handleAuthRequest(), handleRequest(), hasValidSession() (+8 more)

### Community 10 - "Community 10"
Cohesion: 0.11
Nodes (6): _is_private(), list_capture_interfaces(), environment_defaults(), public_settings(), normalize_indicator(), timestamp()

### Community 11 - "Community 11"
Cohesion: 0.11
Nodes (5): DetectionWindowEngine, LiveTrafficMonitor, packet_observation(), LiveDetectionWindowTests, LivePacketAdapterTests

### Community 12 - "Community 12"
Cohesion: 0.06
Nodes (34): concurrency, cancel-in-progress, group, name, runs-on, steps, strategy, CYBERGUARD_DATA_DIR (+26 more)

### Community 13 - "Community 13"
Cohesion: 0.08
Nodes (5): EmbeddingProvider, DirectoryKnowledgeSource, DocumentNormalizer, KnowledgeSource, KnowledgeIngestionService

### Community 14 - "Community 14"
Cohesion: 0.09
Nodes (16): Router, packetsDropped_, packetsForwarded_, packetsReceived_, routingTable_, Router::addRoute(), Router::forwardPacket(), Router::getPacketsDropped() (+8 more)

### Community 15 - "Community 15"
Cohesion: 0.13
Nodes (9): CitationBuilder, ContextAssembler, LLMProvider, GroundedAnswer, HybridRetriever, RAGQueryService, GroundedAnswerValidator, ContextAndValidatorTests (+1 more)

### Community 17 - "Community 17"
Cohesion: 0.09
Nodes (13): Workstation, packetsDropped_, packetsReceived_, packetsSent_, Server::receivePacket(), Workstation::createPacket(), Workstation::getPacketsDropped(), Workstation::getPacketsReceived() (+5 more)

### Community 18 - "Community 18"
Cohesion: 0.14
Nodes (9): evaluate_rows(), load_labeled_rows(), main(), _metrics(), split_by_group(), threshold_sweep(), score_observation(), EvaluationTests (+1 more)

### Community 19 - "Community 19"
Cohesion: 0.10
Nodes (11): default_topology(), DetectionEngine, Device, FirewallRule, Host, Link, NetworkGraph, NetworkSimulator (+3 more)

### Community 20 - "Community 20"
Cohesion: 0.13
Nodes (8): correlate_by_fingerprint(), deduplicate(), group_by(), group_by_host(), group_by_port(), host_port_pairs(), match_iocs(), SetOpsTests

### Community 21 - "Community 21"
Cohesion: 0.12
Nodes (4): RetrievalResult, KeywordRetriever, _tokenize(), VectorRetriever

### Community 22 - "Community 22"
Cohesion: 0.10
Nodes (14): Server, openServices_, packetsAccepted_, packetsReceived_, packetsRejected_, Server::closeService(), Server::getPacketsAccepted(), Server::getPacketsReceived() (+6 more)

### Community 24 - "Community 24"
Cohesion: 0.17
Nodes (6): Chunk, StoreKeywordRetriever, cosine_similarity(), VectorStore, RetrieverTests, VectorStoreTests

### Community 26 - "Community 26"
Cohesion: 0.14
Nodes (7): DetectionRule, evaluate_policy(), risk_above_rule(), RuleEngine, severity_rule(), type_rule(), LogicTests

### Community 27 - "Community 27"
Cohesion: 0.15
Nodes (8): _number(), _features(), IsolationForestAnalyzer, load_model(), main(), save_model(), train_model(), IsolationForestTests

### Community 28 - "Community 28"
Cohesion: 0.08
Nodes (10): Packet, destinationIp_, destinationPort_, id_, protocol_, size_, sourceIp_, sourcePort_ (+2 more)

### Community 29 - "Community 29"
Cohesion: 0.17
Nodes (12): ScenarioResult, blocked, delivered, dropped, packetsSent, TrafficScenarioGenerator, record(), TrafficScenarioGenerator::runBruteForce() (+4 more)

### Community 30 - "Community 30"
Cohesion: 0.14
Nodes (3): OllamaAnalyst, FakeResponse, OllamaAnalystTests

### Community 31 - "Community 31"
Cohesion: 0.09
Nodes (11): PortScanAlert, destinationIp, destinationPorts, firstSeen, lastSeen, sourceIp, PortScanDetector, minimumDistinctPorts_ (+3 more)

### Community 32 - "Community 32"
Cohesion: 0.09
Nodes (21): AnomalyDataset, AnomalyScoreHistory, AnomalyScoreResult, api, Health, Incident, IncidentsResponse, IncidentSummary (+13 more)

### Community 33 - "Community 33"
Cohesion: 0.09
Nodes (17): NetworkFlow, aToBBytes, aToBPackets, blockedPackets, bToABytes, bToAPackets, deliveredPackets, droppedPackets (+9 more)

### Community 34 - "Community 34"
Cohesion: 0.15
Nodes (3): create_application(), RuntimeSettingsStore, ApplicationCompositionTests

### Community 35 - "Community 35"
Cohesion: 0.10
Nodes (20): compilerOptions, allowArbitraryExtensions, allowImportingTsExtensions, erasableSyntaxOnly, jsx, lib, module, moduleDetection (+12 more)

### Community 36 - "Community 36"
Cohesion: 0.13
Nodes (16): PacketStatus, ALLOWED, BLOCKED, CREATED, DELIVERED, DROPPED, ROUTING, Packet::getDestinationIp() (+8 more)

### Community 37 - "Community 37"
Cohesion: 0.13
Nodes (5): OllamaEmbeddingProvider, build_rag_services(), default_knowledge_root(), OllamaLLMProvider, StoreVectorRetriever

### Community 38 - "Community 38"
Cohesion: 0.19
Nodes (4): FakeResponse, ThreatFoxFeedTests, ThreatFoxError, ThreatFoxFeed

### Community 39 - "Community 39"
Cohesion: 0.14
Nodes (7): Network::getDeviceCount(), Network::getOnlineDeviceCount(), Network::refreshRouterRoutes(), NetworkDevice::getIpAddress(), NetworkDevice::getName(), NetworkDevice::NetworkDevice(), PortScanDetector::PortScanDetector()

### Community 40 - "Community 40"
Cohesion: 0.16
Nodes (4): FiniteStateMachine, incident_fsm(), validate_transition(), FsmTests

### Community 41 - "Community 41"
Cohesion: 0.16
Nodes (4): build_evidence_tree(), build_knowledge_hierarchy(), TreeNode, TreeTests

### Community 42 - "Community 42"
Cohesion: 0.24
Nodes (4): DocumentChunker, Document, ChunkerTests, make_document()

### Community 45 - "Community 45"
Cohesion: 0.24
Nodes (3): KnowledgeBaseStore, _normalize(), _now()

### Community 46 - "Community 46"
Cohesion: 0.12
Nodes (16): compilerOptions, allowImportingTsExtensions, erasableSyntaxOnly, lib, module, moduleDetection, noEmit, noFallthroughCasesInSwitch (+8 more)

### Community 47 - "Community 47"
Cohesion: 0.14
Nodes (10): Endpoint, ip, port, FlowManager::clear(), FlowManager::getFlows(), FlowManager::makeKey(), NetworkFlow::bytesPerSecond(), NetworkFlow::duration() (+2 more)

### Community 48 - "Community 48"
Cohesion: 0.12
Nodes (16): mountPath, name, sizeGB, generateValue, key, services, disk, dockerContext (+8 more)

### Community 50 - "Community 50"
Cohesion: 0.31
Nodes (15): AnomalyStatus, EvaluationReport, hasFiniteNumbers(), isAnomalyDataset(), isAnomalyScoreHistory(), isAnomalyStatus(), isDatasetList(), isEvaluationReport() (+7 more)

### Community 51 - "Community 51"
Cohesion: 0.15
Nodes (6): FlowManager, flows_, FlowManager::findFlow(), FlowManager::getFlowCount(), FlowManager::observe(), Network::getFlowManager()

### Community 52 - "Community 52"
Cohesion: 0.24
Nodes (3): GraphAnalysisService, GraphServiceTests, make_incident()

### Community 53 - "Community 53"
Cohesion: 0.31
Nodes (4): main(), score_features(), train_baseline(), BaselineTests

### Community 54 - "Community 54"
Cohesion: 0.19
Nodes (8): react-dom@^19.3.1, App(), LoginScreen(), NAV_ITEMS, requiresHostedAuthentication(), ScreenId, SCREENS, react-dom

### Community 55 - "Community 55"
Cohesion: 0.17
Nodes (6): CATEGORY_LABELS, CATEGORY_ORDER, categoryLabel(), EntryDraft, KnowledgeBaseScreen(), KnowledgeView

### Community 56 - "Community 56"
Cohesion: 0.20
Nodes (10): class-variance-authority@^0.7.1, @radix-ui/react-slot@^1.5.0, Badge(), BadgeProps, badgeVariants, Button, ButtonProps, buttonVariants (+2 more)

### Community 57 - "Community 57"
Cohesion: 0.17
Nodes (3): NetworkFixture, network, TEST_F()

### Community 58 - "Community 58"
Cohesion: 0.27
Nodes (10): addEvent(), animatePacket(), deviceCatalog, elements, now(), renderRules(), renderStats(), routePacket() (+2 more)

### Community 59 - "Community 59"
Cohesion: 0.38
Nodes (4): ThreatDetector::detectBruteForce(), ThreatDetector::detectDenialOfService(), ThreatDetector::detectLateralMovement(), validate()

### Community 60 - "Community 60"
Cohesion: 0.36
Nodes (9): DETECTION_LABELS, displayLabel(), EvaluationReport, isDatasetList(), isEvaluationReport(), isFiniteNumber(), isRecord(), isReportAnalytics() (+1 more)

### Community 62 - "Community 62"
Cohesion: 0.20
Nodes (8): Protocol, ICMP, TCP, UDP, Packet::getId(), Packet::getProtocol(), Packet::getTimestamp(), Packet::Packet()

### Community 64 - "Community 64"
Cohesion: 0.22
Nodes (6): BruteKey, destination, port, protocol, source, isPrivateIpv4()

### Community 65 - "Community 65"
Cohesion: 0.25
Nodes (4): CheckResult, SERVICE_CHECKS, SETTING_FIELDS, SettingsScreen()

### Community 66 - "Community 66"
Cohesion: 0.25
Nodes (7): BruteForceAlert, destinationIp, destinationPort, failedAttempts, firstSeen, lastSeen, sourceIp

### Community 67 - "Community 67"
Cohesion: 0.25
Nodes (7): DenialOfServiceAlert, destinationIp, firstSeen, lastSeen, packetCount, sourceIp, totalBytes

### Community 68 - "Community 68"
Cohesion: 0.25
Nodes (5): LateralMovementAlert, firstSeen, internalDestinations, lastSeen, sourceIp

### Community 69 - "Community 69"
Cohesion: 0.38
Nodes (5): emit(), emitAll(), escapeJson(), main(), printScenario()

### Community 71 - "Community 71"
Cohesion: 0.33
Nodes (5): plugins, rules, react/only-export-components, react/rules-of-hooks, $schema

### Community 72 - "Community 72"
Cohesion: 0.33
Nodes (5): @radix-ui/react-select@^2.4.1, SelectContent, SelectItem, SelectTrigger, @radix-ui/react-select

### Community 73 - "Community 73"
Cohesion: 0.33
Nodes (6): scripts, build, dev, lint, preview, test:auth

### Community 74 - "Community 74"
Cohesion: 0.33
Nodes (5): buildCommand, framework, headers, outputDirectory, $schema

## Knowledge Gaps
- **102 isolated node(s):** `flows_`, `packetsCreated`, `packetsDelivered`, `packetsBlocked`, `packetsDropped` (+97 more)
  These have ≤1 connection - possible missing edges. (Counts symbols only; 704 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **21 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `CyberGuardApplication` connect `Community 8` to `Community 0`, `Community 34`, `Community 38`, `Community 6`, `Community 10`, `Community 11`, `Community 44`, `Community 45`, `Community 43`, `Community 49`, `Community 19`, `Community 52`, `Community 23`, `Community 30`?**
  _High betweenness centrality (0.034) - this node is a cross-community bridge._
- **Are the 12 inferred relationships involving `IncidentStore` (e.g. with `CyberGuardApplication` and `CyberGuardCLI`) actually correct?**
  _`IncidentStore` has 12 INFERRED edges - model-reasoned connections that need verification._
- **What connects `flows_`, `packetsCreated`, `packetsDelivered` to the rest of the system?**
  _102 weakly-connected nodes found - possible missing edges._
- **Should `Community 0` be split into smaller, more focused modules?**
  _Cohesion score 0.05630834086118639 - nodes in this community are weakly interconnected._
- **Why does `IncidentStore` connect `Community 0` to `Community 34`, `Community 6`, `Community 8`, `Community 10`, `Community 11`, `Community 23`, `Community 61`?**
  _High betweenness centrality (0.032) - this node is a cross-community bridge._
- **Are the 11 inferred relationships involving `Packet` (e.g. with `FlowManager::makeKey()` and `FlowManager::observe()`) actually correct?**
  _`Packet` has 11 INFERRED edges - model-reasoned connections that need verification._
- **Should `Community 1` be split into smaller, more focused modules?**
  _Cohesion score 0.05079825834542816 - nodes in this community are weakly interconnected._