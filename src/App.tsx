import { useEffect, useState } from 'react';
import { Download, FolderCheck, ShieldCheck, Terminal } from 'lucide-react';

interface PortalHealth {
  status: string;
  authoritative_app: string;
  expected_local_url: string;
  package_available: boolean;
  flask_app_present: boolean;
}

const FLASK_NAV_AREAS = [
  { name: 'Dashboard', route: '/', detail: 'Two real-data sections: File Integrity Monitoring & Authentication Monitoring.' },
  { name: 'File Integrity Monitoring', route: '/fim', detail: 'Monitored/created/modified/deleted counters, SHA-256 changes, and scan health.' },
  { name: 'File Inventory', route: '/inventory', detail: 'Tracked files, current vs. baseline SHA-256 hashes, and baseline authorization.' },
  { name: 'File Events', route: '/events', detail: 'Filterable filesystem integrity events plus link to core FIM Alerts (/alerts).' },
  { name: 'Authentication Monitoring', route: '/auth', detail: 'Real Windows (4624/4625) & Linux/Kali auth log login counts and SUCCESS/FAILED table.' },
  { name: 'Authentication Alerts', route: '/auth-alerts', detail: 'Dedicated 1-to-1 alerts generated strictly from real failed authentication events.' },
  { name: 'Settings', route: '/settings', detail: 'Monitored paths, FIM/auth polling intervals, exclusions, notifications, and SQLite backup.' },
];

export default function App() {
  const [health, setHealth] = useState<PortalHealth | null>(null);

  useEffect(() => {
    fetch('/api/health')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: PortalHealth | null) => setHealth(data))
      .catch(() => setHealth(null));
  }, []);

  return (
    <div className="min-h-screen bg-[#F5F8FC] text-[#172033]">
      <div className="mx-auto max-w-4xl px-6 py-10">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#E2E8F0] pb-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[#2563EB] text-white">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-[#172033]">FileGuard FIM</h1>
              <p className="text-xs text-[#64748B]">Standalone Python Flask Application Package (FIM + Auth Monitoring)</p>
            </div>
          </div>

          {health?.package_available !== false && (
            <a
              href="/api/download-package"
              className="inline-flex items-center gap-2 rounded-md bg-[#2563EB] px-4 py-2 text-sm font-semibold text-white transition hover:bg-[#1D4ED8]"
            >
              <Download className="h-4 w-4" />
              Download FileGuard-FIM.zip
            </a>
          )}
        </header>

        <section className="mt-6 rounded-lg border border-[#BFDBFE] bg-[#EFF6FF] p-4 text-sm">
          <p className="font-semibold text-[#172033]">Two focused modules: File Integrity Monitoring &amp; Authentication Monitoring.</p>
          <p className="mt-1 text-[#475569]">
            Threat Detection, Threat Hunting, MITRE ATT&amp;CK, and GRC have been removed. This preview hosts the
            standalone package download because Flask, SQLAlchemy, Watchdog, pywin32, and pytest are not installed in
            this browser-preview container.
          </p>
        </section>

        <section className="mt-6 rounded-lg border border-[#E2E8F0] bg-white p-6">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#172033]">
            <FolderCheck className="h-4 w-4 text-[#16A34A]" />
            <span>Flask Sidebar Navigation (7 Items, Zero JavaScript UI)</span>
          </div>
          <div className="mt-4 overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-[#E2E8F0] text-xs uppercase tracking-wider text-[#64748B]">
                  <th className="py-2 pr-4 font-semibold">Page</th>
                  <th className="py-2 pr-4 font-semibold">Route</th>
                  <th className="py-2 font-semibold">Purpose</th>
                </tr>
              </thead>
              <tbody>
                {FLASK_NAV_AREAS.map((area) => (
                  <tr key={area.route} className="border-b border-[#E2E8F0] last:border-b-0">
                    <td className="py-2.5 pr-4 font-medium text-[#172033] whitespace-nowrap">{area.name}</td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-[#2563EB] whitespace-nowrap">{area.route}</td>
                    <td className="py-2.5 text-[#64748B]">{area.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="mt-6 grid gap-4 md:grid-cols-2">
          <div className="rounded-lg border border-[#E2E8F0] bg-white p-5">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#172033]">
              <Terminal className="h-4 w-4 text-[#2563EB]" />
              <span>Windows 10 / 11</span>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 font-mono text-xs text-[#172033]">
{`cd FileGuard-FIM
python -m venv venv
.\\venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
pytest -q
python app.py`}
            </pre>
          </div>

          <div className="rounded-lg border border-[#E2E8F0] bg-white p-5">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#172033]">
              <Terminal className="h-4 w-4 text-[#2563EB]" />
              <span>Kali Linux</span>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 font-mono text-xs text-[#172033]">
{`cd FileGuard-FIM
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pytest -q
python3 app.py`}
            </pre>
          </div>
        </section>

        <footer className="mt-6 flex flex-wrap items-center justify-between gap-2 text-xs text-[#64748B]">
          <span>
            Expected Flask URL: <code className="font-mono text-[#2563EB]">http://127.0.0.1:5000/</code>
          </span>
          <span>Developed by Isha Sonaria &middot; VRSecurity Organisation</span>
        </footer>
      </div>
    </div>
  );
}
