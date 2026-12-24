import React, {useEffect, useState} from "react";

export default function ModelHealth({request, refresh}) {
  const [hours, setHours] = useState(24);
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    setPending(true);
    setError("");
    Promise.all(["/api/models", "/api/models/drift?hours=" + hours, "/api/metrics"]
      .map(path => request(path, {signal: controller.signal})))
      .then(([models, drift, metrics]) => {
        if (!controller.signal.aborted) setData({models, drift, metrics});
      })
      .catch(error => { if (!controller.signal.aborted) setError(error.message); })
      .finally(() => { if (!controller.signal.aborted) setPending(false); });
    return () => controller.abort();
  }, [request, refresh, hours]);

  return <>
    {error && <p className="error" role="alert">{error}</p>}
    {pending && <p role="status">Loading monitoring data…</p>}
    {data && <>
      <section>
        <div className="sectionHead"><div><h2>Model versions</h2><p>Currently selected detection models.</p></div></div>
        <div className="tableWrap"><table><thead><tr><th>Model</th><th>Version</th></tr></thead><tbody>
          {Object.entries({Classifier: data.models.classifier, "Isolation Forest": data.models.anomaly, "Retry histogram": data.models.authentication})
            .map(([name, version]) => <tr key={name}><td>{name}</td><td className="mono">{version}</td></tr>)}
        </tbody></table></div>
      </section>
      <section>
        <div className="sectionHead"><div><h2>Feature drift</h2><p>{data.drift.samples} scored samples · Minimum {data.drift.minimum_samples} required.</p></div>
          <label>Period <select aria-label="Drift period" value={hours} onChange={e => setHours(Number(e.target.value))}>
            <option value={6}>6 hours</option><option value={24}>24 hours</option><option value={72}>72 hours</option><option value={168}>7 days</option>
          </select></label></div>
        <div className="tableWrap"><table><thead><tr><th>Feature</th><th>PSI</th><th>Status</th></tr></thead><tbody>
          {Object.entries(data.drift.features).map(([name, feature]) => <tr key={name}>
            <td>{name.replaceAll("_", " ")}</td><td>{feature.psi ?? "—"}</td>
            <td><span className={"tag " + (feature.status === "stable" ? "safe" : "warn")}>{feature.status.replaceAll("_", " ")}</span></td>
          </tr>)}
        </tbody></table></div>
      </section>
      <section>
        <div className="sectionHead"><div><h2>Service performance</h2><p>HTTP request metrics since the service last started.</p></div></div>
        <div className="tableWrap"><table><thead><tr><th>Route</th><th>Requests</th><th>Errors</th><th>Mean latency</th><th>Max latency</th></tr></thead><tbody>
          {Object.entries(data.metrics.requests).sort((a,b) => b[1].requests-a[1].requests).map(([route, row]) => <tr key={route}>
            <td className="mono">{route}</td><td>{row.requests}</td><td>{row.errors}</td><td>{row.mean_ms} ms</td><td>{row.max_ms} ms</td>
          </tr>)}
        </tbody></table></div>
      </section>
    </>}
  </>;
}
