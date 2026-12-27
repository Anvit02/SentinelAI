
import React, { useEffect, useState, useCallback, useRef } from "react";
import ModelHealth from "./ModelHealth.jsx";
import LiveOverview from "./LiveOverview.jsx";
import Copilot from "./Copilot.jsx";
import { createRoot } from "react-dom/client";

import {
  Shield,
  Activity,
  Search,
  AlertTriangle,
  CheckCircle,
  ArrowRight,
  RefreshCw,
  Database,
  Clock,
} from "lucide-react";

import "./style.css";


// ============================================================
// API CONFIGURATION
// ============================================================

const API = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8000";


// ============================================================
// STATUS CONFIGURATION
// ============================================================

const STATUS_OPTIONS = [
  {
    value: "awaiting_human_review",
    label: "Awaiting Review",
  },
  {
    value: "in_progress",
    label: "In Progress",
  },
  {
    value: "resolved",
    label: "Resolved",
  },
  {
    value: "dismissed",
    label: "Dismissed",
  },
];


// ============================================================
// HELPER FUNCTIONS
// ============================================================

function formatText(value) {
  if (!value) return "Unknown";

  return String(value)
    .replaceAll("_", " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}


function formatDate(value) {
  if (!value) return "Unknown";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return "Unknown";
  }

  return date.toLocaleString();
}


function severityClass(severity) {
  return severity === "low" ? "safe" : "warn";
}


// ============================================================
// MAIN APPLICATION
// ============================================================

function App() {

  // ----------------------------------------------------------
  // APPLICATION STATE
  // ----------------------------------------------------------

  const [page, setPage] = useState("overview");

  const [events, setEvents] = useState([]);

  const [investigations, setInvestigations] = useState([]);

  const [stats, setStats] = useState({
    events: 0,
    investigations: 0,
    critical_investigations: 0,
  });

  const [selected, setSelected] = useState(null);

  const [report, setReport] = useState(null);

  const [error, setError] = useState("");

  const [busy, setBusy] = useState(false);

  const [loading, setLoading] = useState(true);

  const [refreshing, setRefreshing] = useState(false);
  const [search, setSearch] = useState("");
  const invalidSearch = Array.from(search).length > 255;
  const [eventType, setEventType] = useState("");
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [eventPage, setEventPage] = useState(1);
  const [eventTotal, setEventTotal] = useState(0);
  const [pageSize, setPageSize] = useState(10);
  const [hours, setHours] = useState(24);
  const [analytics, setAnalytics] = useState(null);
  const [simulation, setSimulation] = useState({running: false, generated: 0});
  const [simulationPending, setSimulationPending] = useState(false);
  const [connection, setConnection] = useState("Connecting");
  const [role, setRole] = useState(null);
  const [monitoringRefresh, setMonitoringRefresh] = useState(0);
  const readOnly = role !== "analyst";
  const savedScores = new Map(investigations.map(item => [item.event_id, item.risk_score]));
  const requestSequence = useRef(0);
  const reloadRef = useRef(null);


  // ==========================================================
  // API REQUEST HELPER
  // ==========================================================

  const getJSON = useCallback(async (path, options = {}) => {

    let response;

    try {
      response = await fetch(new URL(API + path, window.location.origin), options);
    } catch {
      throw new Error(
        "Unable to connect to FastAPI. " +
        "Check that the backend is running and reachable."
      );
    }

    if (!response.ok) {

      let message = `Request failed (${response.status})`;

      try {
        const data = await response.json();

        if (typeof data.detail === "string") {
          message = data.detail;
        }
      } catch {
        // Keep the HTTP error message.
      }

      throw new Error(message);
    }

    return response.json();

  }, []);


  // ==========================================================
  // LOAD DASHBOARD DATA
  // ==========================================================

  const loadDashboard = useCallback(async () => {
    const sequence = ++requestSequence.current;
    const params = new URLSearchParams({
      search, event_type: eventType, alerts_only: String(alertsOnly),
      page: String(eventPage), page_size: String(pageSize),
    });
    const [eventData, investigationData, statsData, analyticsData, simulationData, sessionData] = await Promise.all([
      invalidSearch ? {items: [], total: 0} : getJSON("/api/event-feed?" + params),
      getJSON("/api/investigation-feed"),
      getJSON("/api/stats"),
      getJSON("/api/dashboard/analytics?hours=" + hours),
      getJSON("/api/simulator"),
      getJSON("/api/session"),
    ]);
    if (sequence !== requestSequence.current) return;
    setEvents(eventData.items);
    setEventTotal(eventData.total);
    const lastPage = Math.max(1, Math.ceil(eventData.total / pageSize));
    if (eventPage > lastPage) setEventPage(lastPage);
    setInvestigations(investigationData);
    setStats(statsData);
    setAnalytics(analyticsData);
    setSimulation(simulationData);
    setRole(sessionData.role);
  }, [getJSON, search, invalidSearch, eventType, alertsOnly, eventPage, pageSize, hours]);
  reloadRef.current = loadDashboard;

  useEffect(() => {
    let active = true;
    loadDashboard().then(() => {
      if (active) setError("");
    }).catch(err => {
      if (active) setError(err.message);
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => {
      active = false;
      requestSequence.current += 1;
    };
  }, [loadDashboard]);

  useEffect(() => {
    let active = true;
    let socket;
    let retry;
    function connect() {
      const url = new URL(API + "/ws/events", window.location.origin);
      url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(url);
      socket.onopen = () => { if (active) { setConnection("Live"); setError(""); } };
      socket.onmessage = () => {
        if (active) reloadRef.current().catch(err => { if (active) setError(err.message); });
      };
      socket.onerror = () => { if (active) setConnection("Reconnecting"); };
      socket.onclose = () => {
        if (active) {
          setConnection("Reconnecting");
          retry = setTimeout(connect, 3000);
        }
      };
    }
    connect();
    return () => {
      active = false;
      clearTimeout(retry);
      socket?.close();
    };
  }, []);

  async function toggleSimulation() {
    if (simulationPending || simulation.stopping) return;
    setSimulationPending(true);
    setError("");
    try {
      setSimulation(await getJSON("/api/simulator/" + (simulation.running ? "stop" : "start"), {method: "POST"}));
      await loadDashboard();
    } catch (err) {
      setError(err.message);
    } finally {
      setSimulationPending(false);
    }
  }

  function filterUser(user) {
    setSearch(user);
    setEventType("");
    setAlertsOnly(false);
    setEventPage(1);
  }

  // ==========================================================
  // REFRESH DATA
  // ==========================================================

  async function refreshData() {

    if (refreshing || busy) return;

    setRefreshing(true);

    setError("");

    try {

      await loadDashboard();

    } catch (err) {

      setError(err.message);

    } finally {

      setRefreshing(false);

    }

  }


  // ==========================================================
  // RUN INVESTIGATION
  // ==========================================================

  async function investigate(event) {

    if (busy) return;

    setBusy(true);

    setError("");

    setSelected(event);

    setReport(null);

    try {

      const data = await getJSON(
        "/api/investigations/" + encodeURIComponent(event.id),
        {
          method: "POST",
        }
      );

      setReport(data);

      await loadDashboard();

      setPage("overview");

    } catch (err) {

      setError(err.message);

    } finally {

      setBusy(false);

    }

  }


  // ==========================================================
  // OPEN INVESTIGATIONS PAGE
  // ==========================================================

  async function openInvestigations() {

    setPage("investigations");

    setError("");

    try {

      const data = await getJSON("/api/investigation-feed");

      setInvestigations(data);

    } catch (err) {

      setError(err.message);

    }

  }


  // ==========================================================
  // VIEW SAVED INVESTIGATION REPORT
  // ==========================================================

  async function viewReport(item) {

    if (busy) return;

    setBusy(true);

    setError("");

    try {

      // Fetch the saved report using its investigation ID.
      // This does NOT create another investigation.

      const data = await getJSON(
        "/api/investigations/" + encodeURIComponent(item.id)
      );

      setReport(data);

      const event = events.find(
        (e) => e.id === data.event_id
      );

      setSelected(event || null);

      setPage("overview");

    } catch (err) {

      setError(err.message);

    } finally {

      setBusy(false);

    }

  }


  // ==========================================================
  // UPDATE INVESTIGATION STATUS
  // ==========================================================

  async function updateStatus(item, status) {

    if (busy) return;

    setBusy(true);

    setError("");

    try {

      const updated = await getJSON(
        "/api/investigations/" + encodeURIComponent(item.id),
        {
          method: "PATCH",

          headers: {
            "Content-Type": "application/json",
          },

          body: JSON.stringify({
            status: status,
          }),
        }
      );

      // Update the visible report if it is the same record.

      setReport((current) => {

        if (current && current.id === updated.id) {
          return updated;
        }

        return current;

      });

      await loadDashboard();

    } catch (err) {

      setError(err.message);

    } finally {

      setBusy(false);

    }

  }


  // ==========================================================
  // DASHBOARD STATISTICS
  // ==========================================================

  const totalEvents = stats.events ?? events.length;

  const totalInvestigations =
    stats.investigations ?? investigations.length;

  const criticalInvestigations =
    stats.critical_investigations ??
    investigations.filter(
      (item) => item.severity === "critical"
    ).length;


  // ==========================================================
  // APPLICATION UI
  // ==========================================================

  return (

    <div className="shell">

      {/* ====================================================
          SIDEBAR
      ==================================================== */}

      <aside>

        <div className="brand">

          <Shield size={25} />

          SENTINEL<span>AI</span>

        </div>


        <div className="sideLabel">
          WORKSPACE
        </div>


        <button type="button"
          className={
            "nav " +
            (page === "overview" ? "active" : "")
          }
          onClick={() => setPage("overview")}
        >

          <Activity size={18} />

          Security Overview

        </button>


        <button type="button"
          className={
            "nav " +
            (page === "investigations" ? "active" : "")
          }
          onClick={openInvestigations}
        >

          <Search size={18} />

          Investigations

        </button>


        <button type="button" className={"nav " + (page === "monitoring" ? "active" : "")}
          onClick={() => setPage("monitoring")}>
          <Activity size={18} /> Model & Service Health
        </button>
        <div className="sideBottom">

          PROTOTYPE v0.9

          <br />

          Synthetic data only

        </div>

      </aside>


      {/* ====================================================
          MAIN CONTENT
      ==================================================== */}

      <main>

        {/* --------------------------------------------------
            PAGE HEADER
        -------------------------------------------------- */}

        <header>

          <div>

            <div className="eyebrow">

              SECURITY OPERATIONS / {page.toUpperCase()}

            </div>


            <h1>

              {page === "overview"
                ? "Threat Intelligence Dashboard"
                : page === "monitoring" ? "Model & Service Health" : "Security Investigations"}

            </h1>


            <p>

              {page === "overview"
                ? "Investigate suspicious events with evidence-backed risk analysis."
                : page === "monitoring" ? "Monitor model versions, feature shifts and API latency." : "Review investigation history and manage analyst workflows."}

            </p>

          </div>


          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "12px",
              flexWrap: "wrap",
            }}
          >

            <button
              type="button"
              onClick={page === "monitoring" ? () => setMonitoringRefresh(value => value + 1) : refreshData}
              disabled={refreshing || busy}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "7px",
              }}
            >

              <RefreshCw size={15} />

              {refreshing ? "Refreshing..." : "Refresh Data"}

            </button>


            <div className="live">

              <span className="dot" />

              {connection}

            </div>
            {role && <span className="tag safe">{role === "analyst" ? "Analyst" : "Viewer"}</span>}

          </div>

        </header>


        {/* --------------------------------------------------
            ERROR MESSAGE
        -------------------------------------------------- */}

        {error && (

          <div className="error" role="alert">

            <AlertTriangle size={17} />

            <span>{error}</span>

          </div>

        )}


        {/* --------------------------------------------------
            INITIAL LOADING
        -------------------------------------------------- */}

        {loading ? (

          <section>

            <div className="empty">

              <RefreshCw size={28} />

              <p>Loading SentinelAI dashboard...</p>

            </div>

          </section>

        ) : page === "monitoring" ? (
          <ModelHealth request={getJSON} refresh={monitoringRefresh} />
        ) : page === "overview" ? (

          <>

            {/* ==============================================
                DASHBOARD STATISTICS
            ============================================== */}

            <div className="stats">

              <div className="stat">

                <small>

                  <Database size={13} />

                  {" "}EVENTS INGESTED

                </small>

                <strong>{totalEvents}</strong>

                <span>
                  Stored security telemetry
                </span>

              </div>


              <div className="stat">

                <small>

                  <AlertTriangle size={13} />

                  {" "}CRITICAL INVESTIGATIONS

                </small>

                <strong>{criticalInvestigations}</strong>

                <span>
                  High-priority analyst review
                </span>

              </div>


              <div className="stat">

                <small>

                  <Search size={13} />

                  {" "}INVESTIGATIONS

                </small>

                <strong>{totalInvestigations}</strong>

                <span>
                  Saved investigation records
                </span>

              </div>

            </div>


            <section className="sectionHead liveControls" aria-label="Synthetic simulator">
              <div>
                <h2>Live telemetry simulator</h2>
                <p>{simulation.running ? "Generating synthetic events" : simulation.stopping ? "Stopping" : "Simulator paused"} · {simulation.generated} generated · {stats.alerts ?? 0} automatic alerts</p>
                {simulation.error && <p role="alert">{simulation.error}</p>}
              </div>
              <button type="button" disabled={readOnly || simulationPending || simulation.stopping} onClick={toggleSimulation}>
                {simulation.running ? "Stop Simulator" : "Start Simulator"}
              </button>
            </section>
            <LiveOverview analytics={analytics} hours={hours} onHours={setHours} onUser={filterUser} />

            {/* ==============================================
                SECURITY EVENT STREAM
            ============================================== */}

            <section>

              <div className="sectionHead">

                <div>

                  <h2>Security event stream</h2>

                  <p>
                    {role === "viewer" ? "Viewer access · open saved reports from Investigations." : "Select an event to run the investigation engine."}
                  </p>

                </div>


                <span className="pill">
                  LIVE DEMO DATA
                </span>

              </div>


              <div className="feedControls">
                <label>Search events <input aria-label="Search events" aria-invalid={invalidSearch} value={search} onChange={e => {setSearch(e.target.value); setEventPage(1);}} placeholder="Event ID, account or IP" /></label>
                <label>Event type <select aria-label="Event type" value={eventType} onChange={e => {setEventType(e.target.value); setEventPage(1);}}>
                  <option value="">All types</option>
                  {["normal_login", "failed_login", "brute_force", "impossible_travel", "token_creation", "privilege_escalation"].map(type => <option key={type} value={type}>{formatText(type)}</option>)}
                </select></label>
                <label><input type="checkbox" checked={alertsOnly} onChange={e => {setAlertsOnly(e.target.checked); setEventPage(1);}} /> Alerts only</label>
                <button type="button" onClick={() => {setSearch(""); setEventType(""); setAlertsOnly(false); setEventPage(1);}}>Clear Filters</button>
              </div>
              {invalidSearch && <p className="error" role="alert">Search must be 255 characters or fewer.</p>}
              <div className="tableWrap">

                <table>

                  <thead>

                    <tr>

                      <th>EVENT</th>

                      <th>USER</th>

                      <th>IP ADDRESS</th>

                      <th>TYPE</th>

                      <th>ASSESSMENT</th>
                      <th>ACTION</th>

                    </tr>

                  </thead>


                  <tbody>

                    {!invalidSearch && events.map((event) => (

                      <tr key={event.id}>

                        <td className="mono">
                          {event.id}
                        </td>


                        <td>
                          {event.user}
                        </td>


                        <td className="mono">
                          {event.ip}
                        </td>


                        <td>

                          <span
                            className={
                              "tag " +
                              (event.type === "normal_login"
                                ? "safe"
                                : "warn")
                            }
                          >

                            {formatText(event.type)}

                          </span>

                        </td>


                        <td>
                          {event.assessment ? (
                            <span className={"tag " + (event.assessment.alert ? "warn" : "safe")}>
                              {event.assessment.alert ? "Automatic alert" : "Scored"} · {event.assessment.rule_score}/100
                            </span>
                          ) : <span>{savedScores.has(event.id)
                            ? "Investigated · " + savedScores.get(event.id) + "/100"
                            : "No live assessment"}</span>}
                        </td>
                        <td>
                          <button
                            type="button"
                            onClick={() => investigate(event)}
                            disabled={readOnly || busy || refreshing}
                          >

                            Investigate

                            <ArrowRight size={14} />

                          </button>

                        </td>

                      </tr>

                    ))}

                  </tbody>

                </table>

              </div>


              {!invalidSearch && <div className="feedControls">
                <button type="button" disabled={eventPage <= 1} onClick={() => setEventPage(value => value - 1)}>Previous</button>
                <span>Page {eventPage} of {Math.max(1, Math.ceil(eventTotal / pageSize))} · {eventTotal} events</span>
                <button type="button" disabled={eventPage * pageSize >= eventTotal} onClick={() => setEventPage(value => value + 1)}>Next</button>
                <label>Rows <select aria-label="Events per page" value={pageSize} onChange={e => {setPageSize(Number(e.target.value)); setEventPage(1);}}>
                  <option value={5}>5</option><option value={10}>10</option><option value={25}>25</option>
                </select></label>
              </div>}
              {!invalidSearch && events.length === 0 && (

                <div className="empty">

                  No security events available.

                </div>

              )}

            </section>


            {/* ==============================================
                INVESTIGATION REPORT
            ============================================== */}

            <section className="investigation">

              <div className="sectionHead">

                <div>

                  <h2>Investigation report</h2>

                  <p>
                    Evidence, scoring and recommended analyst response.
                  </p>

                </div>
                {report && <a className="exportLink" href={new URL(API + "/api/investigations/" + encodeURIComponent(report.id) + "/export", window.location.origin).href} download>Export Report (JSON)</a>}

              </div>


              {busy ? (

                <div className="empty">

                  <RefreshCw size={28} />

                  <p>Loading investigation...</p>

                </div>

              ) : report ? (

                <>

                  {/* ----------------------------------------
                      REPORT HEADER
                  ---------------------------------------- */}

                  <div className="reportTop">

                    <div>

                      <small>
                        EVENT {report.event_id}
                      </small>


                      <h3>
                        {report.summary}
                      </h3>


                      <span
                        className={
                          "tag " +
                          severityClass(report.severity)
                        }
                      >

                        {formatText(report.severity)}

                      </span>


                      <p
                        style={{
                          marginTop: "12px",
                          fontSize: "13px",
                          opacity: 0.75,
                        }}
                      >

                        Investigation ID: {report.id}

                      </p>


                      <p
                        style={{
                          marginTop: "6px",
                          fontSize: "13px",
                          opacity: 0.75,
                        }}
                      >

                        <Clock
                          size={13}
                          style={{
                            display: "inline",
                            verticalAlign: "middle",
                          }}
                        />

                        {" "}Created: {formatDate(report.created_at)}

                      </p>


                      <p
                        style={{
                          marginTop: "6px",
                          fontSize: "13px",
                          opacity: 0.75,
                        }}
                      >

                        Status: {formatText(report.status)}

                      </p>

                    </div>


                    <div className="risk">

                      <strong>

                        {report.risk_score}

                        <span>/100</span>

                      </strong>


                      <small>
                        RULE-BASED RISK SCORE
                      </small>

                    </div>

                  </div>


                  {/* ----------------------------------------
                      REPORT DETAILS
                  ---------------------------------------- */}

                  <Copilot key={report.id} investigationId={report.id} request={getJSON} readOnly={readOnly} />

                  {report.hybrid_risk && (
                    <section className="reportTop" aria-label="Hybrid risk assessment">
                      <div>
                        <h4>Hybrid risk assessment</h4>
                        {report.hybrid_risk.mode === "rules_only" ? (
                          <p>Rule-based assessment for this event type.</p>
                        ) : report.hybrid_risk.out_of_distribution ? (
                          <p>Analyst review required. The event is outside the synthetic training range.</p>
                        ) : (
                          <>
                            <p>
                              {report.hybrid_risk.decision === "flagged" ? "Flagged for review" : "Below review threshold"}
                              {" · Score "}
                              {report.hybrid_risk.score.toFixed(2)}/100
                              {" · Threshold "}
                              {report.hybrid_risk.threshold}
                            </p>
                            <p>
                              Rules {report.hybrid_risk.component_points.rules.toFixed(2)}
                              {" · Anomaly "}{report.hybrid_risk.component_points.anomaly.toFixed(2)}
                              {" · Classifier "}{report.hybrid_risk.component_points.classifier.toFixed(2)}
                            </p>
                          </>
                        )}
                        {report.hybrid_risk.mode === "hybrid" && report.hybrid_risk.reasons.length > 0 && (
                          <ul className="riskReasons">
                            {report.hybrid_risk.reasons.map(reason => <li key={reason}>{reason}</li>)}
                          </ul>
                        )}
                        {report.hybrid_risk.classifier_explanation && (
                          <>
                            <p>Classifier SHAP contributions from a baseline of {(100 * report.hybrid_risk.classifier_explanation.baseline).toFixed(1)}%</p>
                            <ul className="featureContributions">
                              {Object.entries(report.hybrid_risk.classifier_explanation.contributions).map(([name, value]) => (
                                <li key={name}>
                                  <span>{formatText(name)}</span>
                                  <span>{value >= 0 ? "+" : ""}{(100 * value).toFixed(2)} pp</span>
                                  <span className="contributionTrack" aria-hidden="true">
                                    <span className={value < 0 ? "negative" : ""} style={{width: `${100 * Math.abs(value)}%`}} />
                                  </span>
                                </li>
                              ))}
                            </ul>
                          </>
                        )}
                      </div>
                    </section>
                  )}

                  {report.authentication_analysis && (
                    <section className="reportTop" aria-label="Authentication model">
                      <div>
                        <h4>Authentication model</h4>
                        <p>
                          {report.authentication_analysis.flagged ? "Flagged" : "Not flagged"}
                          {" · "}
                          {Math.round(report.authentication_analysis.suspicion_score * 100)}% synthetic suspicion score
                        </p>
                        <p>Trained on synthetic retry counts. Analyst review required.</p>
                      </div>
                    </section>
                  )}

                  {report.anomaly_analysis && (
                    <section className="reportTop" aria-label="Anomaly detection">
                      <div>
                        <h4>Anomaly detection</h4>
                        <p>
                          {report.anomaly_analysis.flagged ? "Unusual activity" : "Within baseline"}
                          {" · Isolation Forest score "}
                          {report.anomaly_analysis.anomaly_score.toFixed(4)}
                          {" · Threshold "}
                          {report.anomaly_analysis.threshold.toFixed(4)}
                        </p>
                        <p>
                          {report.anomaly_analysis.features.failed_logins} failed login attempts in this event
                          {" · "}
                          {report.anomaly_analysis.features.recent_failure_events} failure events for this account in 15 minutes
                        </p>
                      </div>
                    </section>
                  )}

                  {report.threat_classification && (
                    <section className="reportTop" aria-label="Threat classification">
                      <div>
                        <h4>Threat classification</h4>
                        <p>
                          {report.threat_classification.label === "suspicious"
                            ? "Suspicious authentication"
                            : "Routine authentication"}
                          {" · Score "}
                          {report.threat_classification.score.toFixed(4)}
                          {" · Threshold "}
                          {report.threat_classification.threshold.toFixed(2)}
                        </p>
                        <p>{formatText(report.threat_classification.model)} · Trained on synthetic telemetry</p>
                      </div>
                    </section>
                  )}

                  <div className="reportGrid">

                    {/* EVIDENCE */}

                    <div>

                      <h4>Evidence signals</h4>


                      {report.evidence?.length ? (

                        report.evidence.map((evidence, index) => (

                          <div
                            className="evidence"
                            key={index}
                          >

                            <AlertTriangle size={16} />

                            <div>

                              <b>

                                {evidence.signal}

                                {" "}

                                <span>
                                  +{evidence.points}
                                </span>

                              </b>


                              <p>
                                {evidence.detail}
                              </p>

                            </div>

                          </div>

                        ))

                      ) : (

                        <div className="evidence">

                          <CheckCircle size={16} />

                          No suspicious signals detected.

                        </div>

                      )}

                    </div>


                    {/* RECOMMENDED ACTIONS */}

                    <div>

                      <h4>
                        Recommended actions · Human approval required
                      </h4>


                      {report.recommended_actions?.map(
                        (action, index) => (

                          <div
                            className="action"
                            key={index}
                          >

                            {index + 1}. {action}

                          </div>

                        )
                      )}


                      <p className="notice">

                        No response actions are automatically executed.

                        Scores are not calibrated probabilities.

                      </p>

                    </div>

                  </div>


                  {/* ----------------------------------------
                      SCORING INFORMATION
                  ---------------------------------------- */}

                  <div
                    style={{
                      marginTop: "18px",
                      fontSize: "12px",
                      opacity: 0.7,
                    }}
                  >

                    Scoring method: {report.scoring_method}

                  </div>

                </>

              ) : (

                <div className="empty">

                  <Shield size={34} />

                  <p>

                    Choose an event and click{" "}

                    <b>Investigate</b>

                    {" "}to generate a report.

                  </p>

                </div>

              )}

            </section>

          </>

        ) : (

          /* =================================================
             INVESTIGATION HISTORY PAGE
          ================================================= */

          <section>

            <div className="sectionHead">

              <div>

                <h2>Investigation History</h2>

                <p>
                  Previously generated security investigations.
                </p>

              </div>


              <span className="pill">

                {totalInvestigations} RECORDS

              </span>

            </div>


            <div className="tableWrap">

              <table>

                <thead>

                  <tr>

                    <th>EVENT</th>

                    <th>SEVERITY</th>

                    <th>RISK SCORE</th>

                    <th>STATUS</th>

                    <th>ACTIONS</th>

                  </tr>

                </thead>


                <tbody>

                  {investigations.map((item) => (

                    <tr key={item.id}>

                      <td className="mono">

                        {item.event_id}

                      </td>


                      <td>

                        <span
                          className={
                            "tag " +
                            severityClass(item.severity)
                          }
                        >

                          {formatText(item.severity)}

                        </span>

                      </td>


                      <td>

                        {item.risk_score}/100

                      </td>


                      <td>

                        <select
                          value={item.status}
                          disabled={readOnly || busy || refreshing}
                          onChange={(e) =>
                            updateStatus(item, e.target.value)
                          }
                        >

                          {STATUS_OPTIONS.map((option) => (

                            <option
                              key={option.value}
                              value={option.value}
                            >

                              {option.label}

                            </option>

                          ))}

                        </select>

                      </td>


                      <td>

                        <button
                          type="button"
                          onClick={() => viewReport(item)}
                          disabled={busy || refreshing}
                        >

                          View Report

                          <ArrowRight size={14} />

                        </button>

                      </td>

                    </tr>

                  ))}

                </tbody>

              </table>

            </div>


            {investigations.length === 0 && (

              <div className="empty">

                <Search size={30} />

                <p>

                  No investigations yet.

                  Investigate an event to get started.

                </p>

              </div>

            )}

          </section>

        )}

      </main>

    </div>

  );

}


// ============================================================
// REACT APPLICATION ENTRY POINT
// ============================================================

createRoot(
  document.getElementById("root")
).render(
  <App />
);
