import React, {useState} from "react";

export default function LiveOverview({analytics, hours, onHours, onUser}) {
  const [selectedHour, setSelectedHour] = useState(null);
  const trend = analytics?.trend ?? [];
  const selected = trend.find(point => point.hour === selectedHour) ?? trend.at(-1);
  const largest = Math.max(1, ...trend.map(point => point.events));
  const time = value => new Date(value).toLocaleString([], {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"});

  return (
    <div className="analyticsGrid">
      <section>
        <div className="sectionHead">
          <div><h2>Risk and event trends</h2><p>Select an hour to inspect telemetry and alerts.</p></div>
          <label>Period <select aria-label="Analytics period" value={hours} onChange={e => onHours(Number(e.target.value))}>
            <option value={6}>6 hours</option><option value={24}>24 hours</option><option value={72}>72 hours</option>
          </select></label>
        </div>
        <div className="chartPanel">
          <div className="chartLegend"><span>Events</span><span>Alerts</span></div>
          <div className="hourChart" aria-label="Hourly event and alert chart">
            {trend.map(point => (
              <button key={point.hour} type="button" className="hourBar"
                aria-label={time(point.hour) + ": " + point.events + " events, " + point.alerts + " alerts"}
                aria-pressed={selected?.hour === point.hour} onClick={() => setSelectedHour(point.hour)}>
                <span className="eventBar" style={{height: `${100 * point.events / largest}%`}}>
                  <span className="alertBar" style={{height: `${point.events ? 100 * point.alerts / point.events : 0}%`}} />
                </span>
              </button>
            ))}
          </div>
          {selected && <p role="status">{time(selected.hour)} · {selected.events} events · {selected.alerts} alerts · Average rule risk {selected.average_rule_risk ?? "unscored"}</p>}
        </div>
      </section>
      <section>
        <div className="sectionHead"><div><h2>User behavior</h2><p>Accounts ranked by alerts and failed attempts.</p></div></div>
        <div className="tableWrap">
          <table>
            <thead><tr><th>Account</th><th>Events</th><th>Failures</th><th>Alerts</th></tr></thead>
            <tbody>{analytics?.users.map(user => (
              <tr key={user.user}>
                <td><button type="button" className="accountFilter" onClick={() => onUser(user.user)}>{user.user}</button></td>
                <td>{user.events}</td><td>{user.failed_logins}</td><td>{user.alerts}</td>
              </tr>
            ))}</tbody>
          </table>
          {!analytics?.users.length && <p className="empty">No activity in this period.</p>}
        </div>
      </section>
    </div>
  );
}
