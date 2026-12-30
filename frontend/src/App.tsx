import { useCallback, useEffect, useState } from 'react'
import type { LabState } from './types'

const REAL_LABEL = 'REAL'
const SIM_LABEL = 'SIMULATED'

function Tag({ kind }: { kind: 'real' | 'simulated' }) {
  return <span className={`tag ${kind}`}>{kind === 'real' ? REAL_LABEL : SIM_LABEL}</span>
}

function Panel({
  title,
  kind,
  children,
}: {
  title: string
  kind: 'real' | 'simulated'
  children: React.ReactNode
}) {
  return (
    <section className="panel">
      <h2>
        {title} <Tag kind={kind} />
      </h2>
      {children}
    </section>
  )
}

export default function App() {
  const [state, setState] = useState<LabState | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await fetch('/api/state')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      setState(await res.json())
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  return (
    <div className="app">
      <header>
        <h1>AWS Security Incident Response Lab</h1>
        <p>ლოკალური, იზოლირებული სასწავლო ლაბი. მხოლოდ ემულატორი, მხოლოდ ფიქტიური credential-ები.</p>
      </header>

      <div className="banner">
        <strong>როგორ იკითხება ეს გვერდი:</strong> ყველა მონაცემი ნაჩვენებია რეალური გამოკითხვით
        (backend → LocalStack / Docker). <Tag kind="real" /> ნიშნავს, რომ ლაბში ეს ნამდვილად
        მოხდა. <Tag kind="simulated" /> ნიშნავს, რომ AWS-ის ქცევა მხოლოდ სიმულირებულია, რადგან
        LocalStack Community მას არ აღასრულებს.
      </div>

      <div style={{ marginBottom: 16, display: 'flex', gap: 12, alignItems: 'center' }}>
        <button onClick={() => void load()} disabled={loading}>
          {loading ? 'იტვირთება…' : 'განახლება'}
        </button>
        {error && <span className="error">შეცდომა: {error}</span>}
        {state && (
          <span className="muted mono">
            {state.emulator.image} · {state.emulator.edition}
          </span>
        )}
      </div>

      {state && (
        <div className="grid">
          <Panel title="IAM იდენტობები" kind="real">
            {state.iam.error && <div className="error">{state.iam.error}</div>}
            {state.iam.users.length === 0 && !state.iam.error && (
              <div className="empty">ჯერ არ არის user-ები. Mission 01 შექმნის მათ.</div>
            )}
            {state.iam.users.map((u) => (
              <div key={u.name} style={{ marginBottom: 14 }}>
                <div className="row">
                  <span className="mono">{u.name}</span>
                  <span className="muted mono">{u.inline_policies.length} policy</span>
                </div>
                {u.access_keys.length === 0 && (
                  <div className="empty" style={{ paddingLeft: 0 }}>
                    access key არ აქვს
                  </div>
                )}
                {u.access_keys.map((k) => (
                  <div className="row" key={k.id} style={{ paddingLeft: 12 }}>
                    <span className="mono muted">{k.id}</span>
                    <span
                      className={`mono ${k.status === 'Active' ? 'status-active' : 'status-inactive'}`}
                    >
                      {k.status}
                    </span>
                  </div>
                ))}
              </div>
            ))}
          </Panel>

          <Panel title="S3 bucket-ები" kind="real">
            {state.s3.error && <div className="error">{state.s3.error}</div>}
            {state.s3.buckets.length === 0 && !state.s3.error && (
              <div className="empty">ჯერ არ არის bucket-ები. Mission 02 შექმნის მათ.</div>
            )}
            {state.s3.buckets.map((b) => (
              <div key={b.name} style={{ marginBottom: 12 }}>
                <div className="row">
                  <span className="mono">{b.name}</span>
                  <span className="muted mono">
                    {b.has_bucket_policy ? 'policy: კი' : 'policy: არა'}
                  </span>
                </div>
                <div className="row" style={{ paddingLeft: 12 }}>
                  <span className="muted">Public Access Block</span>
                  <span className="mono muted">
                    {b.public_access_block.missing ? 'არ არის კონფიგურირებული' : 'კონფიგურირებულია'}
                  </span>
                </div>
              </div>
            ))}
          </Panel>

          <Panel title="კონტეინერები" kind="real">
            {!state.containers.available && (
              <div className="error">{state.containers.error ?? 'Docker მიუწვდომელია'}</div>
            )}
            {state.containers.containers.map((c) => (
              <div className="row" key={c.name}>
                <span className="mono">{c.name}</span>
                <span className="muted mono">{c.status}</span>
              </div>
            ))}
          </Panel>

          <Panel title="მისიები" kind="simulated">
            <div className="empty">M2–M4-ში დაემატება: IAM key, S3 exposure, SSH activity.</div>
          </Panel>
        </div>
      )}

      <footer>
        ლაბის ქსელი: <span className="mono">{state?.lab_network ?? '—'}</span> (internal, ინტერნეტის
        გარეშე). API: <span className="mono">127.0.0.1:8000</span> · UI:{' '}
        <span className="mono">127.0.0.1:5173</span>
      </footer>
    </div>
  )
}
