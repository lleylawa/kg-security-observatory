
import { useEffect, useState, useCallback } from 'react'
import './App.css'

const HEADERS = [
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
]

async function api(path, options) {
  const response = await fetch(`/api${path}`, options)

  if (!response.ok) {
    throw new Error(`Request failed: ${response.status}`)
  }

  return response.json()
}

function Status({ value }) {
  const type = value === true
    ? 'good'
    : value === false
      ? 'bad'
      : 'unknown'

  return (
    <span className={`status ${type}`}>
      {value === true ? 'Yes' : value === false ? 'No' : 'Unknown'}
    </span>
  )
}

function App() {
  const [websites, setWebsites] = useState([])
  const [scans, setScans] = useState([])
  const [connected, setConnected] = useState(false)
  const [loading, setLoading] = useState(true)
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState('Overview')

  const loadData = useCallback(async () => {
    setLoading(true)
    setError('')

    try {
      await api('/health/database')
      setConnected(true)

      const sites = await api('/websites')

      const results = await Promise.all(
        sites.map(async site => {
          const history = await api(
            `/websites/${site.id}/scans`
          )

          return history.map(scan => ({
            ...scan,
            domain: site.domain,
            source: site.source,
          }))
        })
      )

      setWebsites(sites)

      setScans(
        results.flat().sort(
          (a, b) =>
            new Date(b.scanned_at) -
            new Date(a.scanned_at)
        )
      )
    } catch (err) {
      setConnected(false)
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [])

useEffect(() => {
  const timer = setTimeout(() => {
    loadData()
  }, 0)

  return () => clearTimeout(timer)
}, [loadData])

  async function runScan() {
    setScanning(true)
    setError('')

    try {
      await api('/scans/real/test', {
        method: 'POST',
      })

      await loadData()
    } catch (err) {
      setError(err.message)
    } finally {
      setScanning(false)
    }
  }

  const realScans = scans.filter(
    scan => scan.scan_status !== 'test'
  )

  const latestScans = websites
    .map(site =>
      realScans.find(
        scan => scan.website_id === site.id
      )
    )
    .filter(Boolean)

  const filteredWebsites = websites.filter(site =>
    site.domain.toLowerCase().includes(
      search.toLowerCase()
    )
  )

  const percentage = (items, key) => {
    const known = items.filter(
      item => typeof item[key] === 'boolean'
    )

    if (!known.length) return 'N/A'

    return `${Math.round(
      known.filter(item => item[key] === true).length
      / known.length * 100
    )}%`
  }

  const headerStats = HEADERS.map(name => {
    const results = latestScans
      .flatMap(scan => scan.security_headers || [])
      .filter(header => header.header_name === name)

    const known = results.filter(
      header => typeof header.is_present === 'boolean'
    )

    const present = known.filter(
      header => header.is_present
    ).length

    return {
      name,
      present,
      total: known.length,
      percent: known.length
        ? Math.round(present / known.length * 100)
        : null,
    }
  })

  const cards = [
    {
      label: 'Monitored Websites',
      value: websites.length,
      description: 'Registered domains',
      symbol: '◎',
    },
    {
      label: 'HTTPS Availability',
      value: percentage(latestScans, 'https_enabled'),
      description: 'Known HTTPS results',
      symbol: '◇',
    },
    {
      label: 'Valid Certificates',
      value: percentage(latestScans, 'certificate_valid'),
      description: 'Known certificate results',
      symbol: '✓',
    },
    {
      label: 'Saved Real Scans',
      value: realScans.length,
      description: 'Historical observations',
      symbol: '↻',
    },
  ]

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">KG</div>
          <div>
            <h2>KG Observatory</h2>
            <small>Security Intelligence</small>
          </div>
        </div>

        <p className="menu-label">WORKSPACE</p>

        {['Overview', 'Websites', 'Scan History', 'Analytics']
          .map(item => (
            <button
              key={item}
              className={`nav-button ${
                page === item ? 'active' : ''
              }`}
              onClick={() => setPage(item)}
            >
              {item}
            </button>
          ))}

        <div className="sidebar-bottom">
          <div className="connection">
            <span className={
              connected ? 'dot online' : 'dot'
            } />
            {connected ? 'System online' : 'Disconnected'}
          </div>
          <small>Diploma Project · v0.2</small>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <p className="eyebrow">
              SECURITY HYGIENE OBSERVATORY
            </p>
            <h1>{page}</h1>
            <p className="muted">
              Website security monitoring and analysis
            </p>
          </div>

          <div className="actions">
            <button
              className="secondary-button"
              onClick={loadData}
              disabled={loading || scanning}
            >
              Refresh
            </button>

            <button
              className="primary-button"
              onClick={runScan}
              disabled={scanning || loading}
            >
              {scanning ? 'Scanning...' : '+ Run Test Scan'}
            </button>
          </div>
        </header>

        <div className="notice">
          Development mode — test domain observations.
          Not representative of the .kg domain zone.
        </div>

        {error && <div className="error">{error}</div>}

        {loading && <p className="muted">Loading data...</p>}

        {page === 'Overview' && (
          <section className="cards">
            {cards.map(card => (
              <article className="metric-card" key={card.label}>
                <div className="metric-top">
                  <span>{card.label}</span>
                  <span className="metric-icon">
                    {card.symbol}
                  </span>
                </div>
                <h2>{card.value}</h2>
                <small>{card.description}</small>
              </article>
            ))}
          </section>
        )}

        {(page === 'Overview' || page === 'Analytics') && (
          <section className="panel">
            <h2>Security Header Adoption</h2>
            <p className="muted">
              Latest real observation for each website
            </p>

            <div className="chart">
              {headerStats.map(header => (
                <div className="chart-row" key={header.name}>
                  <div className="chart-label">
                    <span>{header.name}</span>
                    <strong>
                      {header.percent === null
                        ? 'N/A'
                        : `${header.percent}%`}
                    </strong>
                  </div>
                  <div className="track">
                    <div
                      className="bar"
                      style={{
                        width: `${header.percent ?? 0}%`
                      }}
                    />
                  </div>
                  <small className="muted">
                    {header.present} of {header.total}
                    {' '}known results
                  </small>
                </div>
              ))}
            </div>
          </section>
        )}

        {(page === 'Overview' || page === 'Websites') && (
          <section className="panel">
            <div className="panel-heading">
              <div>
                <h2>Monitored Websites</h2>
                <p className="muted">
                  Latest website security observations
                </p>
              </div>
              <input
                placeholder="Search domain..."
                value={search}
                onChange={e => setSearch(e.target.value)}
              />
            </div>

            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>HTTPS</th>
                    <th>Certificate</th>
                    <th>TLS</th>
                    <th>Headers</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredWebsites.map(site => {
                    const scan = latestScans.find(
                      s => s.website_id === site.id
                    )

                    const headers =
                      scan?.security_headers || []

                    const known = headers.filter(
                      h => typeof h.is_present === 'boolean'
                    )

                    const present = known.filter(
                      h => h.is_present
                    ).length

                    return (
                      <tr key={site.id}>
                        <td>
                          <strong>{site.domain}</strong>
                          <small className="domain-source">
                            {site.source || 'Unspecified'}
                          </small>
                        </td>
                        <td>
                          <Status value={scan?.https_enabled} />
                        </td>
                        <td>
                          <Status value={scan?.certificate_valid} />
                        </td>
                        <td>{scan?.tls_version || '—'}</td>
                        <td>
                          {known.length
                            ? `${present}/${known.length}`
                            : 'N/A'}
                        </td>
                        <td>{scan?.scan_status || 'Not scanned'}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>

              {!filteredWebsites.length && (
                <p className="muted">No websites found.</p>
              )}
            </div>
          </section>
        )}

        {(page === 'Overview' || page === 'Scan History') && (
          <section className="panel">
            <h2>Scan History</h2>
            <p className="muted">
              Historical security observations
            </p>

            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Domain</th>
                    <th>Date</th>
                    <th>TLS Version</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map(scan => (
                    <tr key={scan.id}>
                      <td>#{scan.id}</td>
                      <td>{scan.domain}</td>
                      <td>
                        {new Date(
                          scan.scanned_at
                        ).toLocaleString()}
                      </td>
                      <td>{scan.tls_version || '—'}</td>
                      <td>
                        <span className={`status ${
                          scan.scan_status === 'completed'
                            ? 'good'
                            : 'unknown'
                        }`}>
                          {scan.scan_status === 'test'
                            ? 'Synthetic test'
                            : scan.scan_status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>

              {!scans.length && (
                <p className="muted">No scans recorded.</p>
              )}
            </div>
          </section>
        )}

        <footer>
          KG Security Observatory — Research Prototype
        </footer>
      </main>
    </div>
  )
}

export default App
