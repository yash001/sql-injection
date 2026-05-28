import React, { useState, useEffect } from "react";
import {
  Terminal, Shield, Database, ChevronRight,
  Play, Skull, Bug, AlertOctagon, Crosshair,
  ScrollText, RefreshCw,
} from "lucide-react";
import "./App.css";

/* ------------------------------------------------------------------ */
/* API SERVICE                                                        */
/* ------------------------------------------------------------------ */
const API_BASE = "http://localhost:5000/api";

async function callAPI(endpoint, data, mode) {
  const url = `${API_BASE}/${mode}/${endpoint}`;
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    });
    return await res.json();
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

async function resetDatabase() {
  try {
    const res = await fetch(`${API_BASE}/db/reset`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    return await res.json();
  } catch (err) {
    return { success: false, error: err.message };
  }
}

/* ------------------------------------------------------------------ */
/* SUB-COMPONENTS                                                     */
/* ------------------------------------------------------------------ */

const SectionLabel = ({ num, title, subtitle }) => (
  <div className="section-label">
    <div className="section-label__meta">
      {/* <span className="section-label__num">§ {num}</span> */}
      <div className="section-label__rule" />
    </div>
    <h2 className="section-label__title">{title}</h2>
    {subtitle && <p className="section-label__subtitle">{subtitle}</p>}
  </div>
);

/* Syntax-highlighted SQL display */
const SQLQuery = ({ mode, username, password }) => {
  if (mode === "secure") {
    return (
      <div className="sql-block">
        <div className="sql-line">
          <span className="sql-kw">SELECT</span>
          {" "}id, username, role{" "}
          <span className="sql-kw">FROM</span>
          {" "}users
        </div>
        <div className="sql-line">
          <span className="sql-kw">WHERE</span>
          {" "}username ={" "}
          <span className="sql-param">%s</span>
          {" "}<span className="sql-kw">AND</span>
          {" "}password ={" "}
          <span className="sql-param">%s</span>
        </div>
        <div className="sql-comment">
          {"-- bound params: ["}
          {JSON.stringify(username || "")}
          {", "}
          {JSON.stringify(password || "")}
          {"]"}
        </div>
      </div>
    );
  }

  return (
    <div className="sql-block sql-block--vuln">
      <div className="sql-line">
        <span className="sql-kw">SELECT</span>
        {" "}id, username, role{" "}
        <span className="sql-kw">FROM</span>
        {" "}users
      </div>
      <div className="sql-line sql-line--wrap">
        <span className="sql-kw">WHERE</span>
        <span>{" "}username = </span>
        <span className="sql-str">&apos;</span>
        <span className="sql-inject-val">{username || ""}</span>
        <span className="sql-str">&apos;</span>
        <span className="sql-kw"> AND </span>
        <span> password = </span>
        <span className="sql-str">&apos;</span>
        <span className="sql-inject-val">{password || ""}</span>
        <span className="sql-str">&apos;</span>
      </div>
    </div>
  );
};

/* ------------------------------------------------------------------ */
/* MAIN APP                                                           */
/* ------------------------------------------------------------------ */
export default function App() {
  const [mode, setMode]           = useState("vuln");
  const [username, setUsername]   = useState("");
  const [password, setPassword]   = useState("");
  const [result, setResult]       = useState(null);
  const [execCount, setExecCount] = useState(0);
  const [resetting, setResetting] = useState(false);

  const run = async () => {
    const response = await callAPI("login", { username, password }, mode);

    // Prefer the full `rows` array when the backend returns more than one
    // match (e.g. OR-tautology). Fall back to the single `row` object for
    // single-record responses (legitimate login, comment bypass, etc.).
    const hasMultiRows = Array.isArray(response.rows) && response.rows.length > 1;
    const rowObjects = hasMultiRows
      ? response.rows
      : (response.row ? [response.row] : (response.rows || []));

    const transformedResult = {
      ok:    response.ok,
      rows:  rowObjects.map(r => Object.values(r)),
      cols:  rowObjects[0] ? Object.keys(rowObjects[0]) : [],
      leaked: mode === "vuln" && (
        response.rows?.length > 1 ||
        (response.row && Object.keys(response.row).length > 0)
      ),
      error:  response.error,
      note:   response.stacked_result ||
              (response.stacked_results?.length > 0
                ? "Stacked query executed successfully!"
                : response.sql ? "Query executed" : null),
      attack: response.stacked_result ? "STACKED QUERY" : null,
      sql:    response.sql,
      stacked_results: response.stacked_results,
    };
    setResult(transformedResult);
    setExecCount(c => c + 1);
  };

  const handleReset = async () => {
    setResetting(true);
    const response = await resetDatabase();
    setResult(
      response.success
        ? { ok: true,  rows: [], leaked: false,
            note: "Database has been reset. The audit table has been restored." }
        : { ok: false, error: response.error,
            note: "Failed to reset database" }
    );
    setResetting(false);
  };

  useEffect(() => { setResult(null); }, [mode]);

  const PRESETS = [
    { label: "Legitimate login",            desc: "Normal credentials (no injection)",
      user: "alice",                         pass: "password1" },
    { label: "Probe (unbalanced quote)",    desc: "Trigger an error to confirm injection",
      user: "admin'",                        pass: "x" },
    { label: "Comment bypass",              desc: "Terminate string, comment out password check",
      user: "admin' #",                      pass: "anything" },
    { label: "OR-tautology",               desc: "Make WHERE clause always true",
      user: "' OR '1'='1' #",               pass: "anything" },
    { label: "Stacked query (DROP audit)",  desc: "Drop the audit table via stacked query",
      user: "admin'; DROP TABLE audit; ## ", pass: "x" },
  ];

  return (
    <div className="app">

      {/* ── HEADER ─────────────────────────────────────────────── */}
      <header className="app-header">
        <div className="app-header__grain" aria-hidden="true" />
        <div className="app-header__inner">
          <h1 className="app-header__title">
            SQL{" "}
            <em className="app-header__title-accent">Injection</em>
          </h1>
        </div>
      </header>

      {/* ── MAIN CONTENT ────────────────────────────────────────── */}
      <main className="app-main">

        <SectionLabel
          title="The attack console"
          subtitle="run payloads against a live simulation"
        />

        {/* Mode toggle row */}
        <div className="toolbar">
          <span className="toolbar__label">Backend mode</span>
          <div className="mode-toggle">
            {[
              { id: "vuln",   label: "VULNERABLE",    Icon: Bug    },
              { id: "secure", label: "PARAMETERISED", Icon: Shield },
            ].map(m => (
              <button
                key={m.id}
                onClick={() => setMode(m.id)}
                className={[
                  "mode-btn",
                  m.id === "vuln"   ? "mode-btn--sep"       : "",
                  mode === m.id && m.id === "vuln"   ? "mode-btn--active-vuln" : "",
                  mode === m.id && m.id === "secure" ? "mode-btn--active-safe" : "",
                ].filter(Boolean).join(" ")}
              >
                <m.Icon size={12} aria-hidden="true" />
                {m.label}
              </button>
            ))}
          </div>
        </div>

        {/* Two-column console */}
        <div className="console-grid">

          {/* ── LEFT PANEL — craft request ── */}
          <div className="panel panel--left">

            <p className="panel__heading">
              <Crosshair size={11} aria-hidden="true" />
              CRAFT REQUEST
            </p>

            <div className="form-group">
              <label className="form-field">
                <span className="form-field__label">USERNAME</span>
                <input
                  className="form-field__input"
                  value={username}
                  onChange={e => setUsername(e.target.value)}
                  placeholder="alice"
                  spellCheck="false"
                  autoComplete="off"
                />
              </label>
              <label className="form-field">
                <span className="form-field__label">PASSWORD</span>
                <input
                  className="form-field__input"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="••••••••"
                  spellCheck="false"
                  autoComplete="off"
                />
              </label>
            </div>

            <button
              className={`exec-btn${mode === "vuln" ? " exec-btn--vuln" : " exec-btn--safe"}`}
              onClick={run}
            >
              <Play size={12} fill="currentColor" aria-hidden="true" />
              Execute Request
            </button>

            <div className="divider-dash" aria-hidden="true" />

            <p className="panel__heading panel__heading--gap">
              <ScrollText size={11} aria-hidden="true" />
              PRESET PAYLOADS
            </p>

            <div className="payload-list">
              {PRESETS.map((p, i) => (
                <button
                  key={i}
                  className="payload-btn"
                  onClick={() => { setUsername(p.user); setPassword(p.pass); setResult(null); }}
                >
                  <span className="payload-btn__row">
                    <span className="payload-btn__label">{p.label}</span>
                    <ChevronRight size={12} className="payload-btn__arrow" aria-hidden="true" />
                  </span>
                  <span className="payload-btn__desc">{p.desc}</span>
                </button>
              ))}
            </div>

          </div>

          {/* ── RIGHT PANEL — query + result ── */}
          <div className="panel panel--right">

            {/* Query sub-pane */}
            <div className="sub-pane sub-pane--query">
              <div className="pane-header">
                <span className="pane-header__left">
                  <Terminal size={11} aria-hidden="true" />
                  QUERY SENT TO MySQL
                </span>
                <span className={`query-mode-badge${mode === "vuln" ? " query-mode-badge--vuln" : " query-mode-badge--safe"}`}>
                  {mode === "vuln" ? "STRING BUILD" : "PREPARED STMT"}
                </span>
              </div>
              <div className="code-box">
                <SQLQuery mode={mode} username={username} password={password} />
              </div>
            </div>

            {/* Result sub-pane */}
            <div className="sub-pane sub-pane--result" key={execCount}>
              <div className="pane-header">
                <span className="pane-header__left">
                  <Database size={11} aria-hidden="true" />
                  DATABASE RESPONSE
                </span>
                <div className="result-actions">
                  {result?.stacked_results && (
                    <span className="status-badge status-badge--danger">STACKED QUERY EXECUTED</span>
                  )}
                  {result?.leaked && mode === "vuln" && (
                    <span className="status-badge status-badge--danger">DATA EXFILTRATED</span>
                  )}
                  {result && !result.leaked && mode === "secure" && (
                    <span className="status-badge status-badge--safe">SAFE</span>
                  )}
                  {result?.stacked_results?.length > 0 && (
                    <button
                      className="reset-btn"
                      onClick={handleReset}
                      disabled={resetting}
                    >
                      <RefreshCw
                        size={12}
                        className={resetting ? "spin" : ""}
                        aria-hidden="true"
                      />
                      {resetting ? "Resetting…" : "Reset DB"}
                    </button>
                  )}
                </div>
              </div>

              {/* Awaiting placeholder */}
              {!result && (
                <div className="awaiting">
                  <span className="blink">awaiting query</span>
                </div>
              )}

              {/* Results */}
              {result && (
                <div className="result-body slide-up">

                  {result.error && (
                    <div className="alert alert--danger">
                      <AlertOctagon size={14} className="alert__icon" aria-hidden="true" />
                      <span>{result.error}</span>
                    </div>
                  )}

                  {result.stacked_results?.length > 0 && (
                    <div className="alert alert--danger alert--left-bar">
                      <Skull size={14} className="alert__icon" aria-hidden="true" />
                      <div>
                        <strong className="alert__title">Stacked Query Executed!</strong>
                        <div className="alert__body">
                          {result.stacked_results.map((r, i) => (
                            <div key={i}>{Array.isArray(r) ? r.join(" - ") : String(r)}</div>
                          ))}
                        </div>
                        <div className="alert__footer">
                          ⚠️ The database schema has been modified. Use the "Reset DB" button to restore.
                        </div>
                      </div>
                    </div>
                  )}

                  {result.sql && mode === "vuln" && (
                    <div className="actual-sql">
                      <span className="actual-sql__label">Actual SQL:</span>
                      <div className="actual-sql__value">{result.sql}</div>
                    </div>
                  )}

                  {result.rows?.length > 0 && (
                    <div className="data-table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            {result.cols.map((c, i) => <th key={i}>{c}</th>)}
                          </tr>
                        </thead>
                        <tbody>
                          {result.rows.map((row, ri) => (
                            <tr
                              key={ri}
                              className="data-row slide-up"
                              style={{ "--row-delay": `${ri * 60}ms` }}
                            >
                              {row.map((cell, ci) => {
                                const col = String(result.cols[ci]).toLowerCase();
                                const sensitive = result.leaked && (
                                  col.includes("pass") || col.includes("key") || col.includes("secret")
                                );
                                return (
                                  <td key={ci} className={sensitive ? "is-sensitive" : ""}>
                                    {cell === null
                                      ? <span className="null-val">NULL</span>
                                      : String(cell)}
                                  </td>
                                );
                              })}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {(!result.rows || result.rows.length === 0) &&
                    !result.error && !result.stacked_results && (
                    <div className="zero-rows">
                      Query returned <strong>0 rows</strong>.
                    </div>
                  )}

                  {result.note && !result.stacked_results && (
                    <div className={`result-note${result.leaked ? " result-note--danger" : " result-note--safe"}`}>
                      <span className="result-note__tag">NOTE</span>
                      {result.note}
                    </div>
                  )}

                  {result.attack && (
                    <div className="attack-label">
                      → ATTACK CLASS: {result.attack.toUpperCase()}
                    </div>
                  )}

                </div>
              )}
            </div>

          </div>
        </div>
      </main>
    </div>
  );
}