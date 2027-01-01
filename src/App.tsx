import { useEffect, useMemo, useState } from 'react';
import { Activity, ShieldAlert, GitCompareArrows, BookOpen, X } from 'lucide-react';
import { auditConfig } from './engine/auditor';
import { DEMO_CONFIGS, type DemoConfig } from './engine/demos';
import { parseFirewallConfig } from './engine/parseAny';
import { simulatePacket } from './engine/simulator';
import type { TestPacket } from './engine/types';
import { AuditPanel } from './components/AuditPanel';
import { ConfigEditor } from './components/ConfigEditor';
import { Header } from './components/Header';
import { HelpGuidePanel, type HelpScenario } from './components/HelpGuidePanel';
import { PacketBuilder } from './components/PacketBuilder';
import { PacketFlowView } from './components/PacketFlowView';
import { PreFlightPanel } from './components/PreFlightPanel';
import { detectInitialLocale, saveLocale, TRANSLATIONS, type Locale } from './i18n';

type ActiveTab = 'simulator' | 'audit' | 'preflight' | 'help';
type ThemeMode = 'light' | 'dark';

function detectInitialTheme(): ThemeMode {
  try {
    return localStorage.getItem('routelens_theme') === 'dark' ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

export function App() {
  const [locale, setLocale] = useState<Locale>(() => detectInitialLocale());
  const [theme, setTheme] = useState<ThemeMode>(() => detectInitialTheme());
  const [activeDemo, setActiveDemo] = useState<DemoConfig>(DEMO_CONFIGS[0]);
  const [configText, setConfigText] = useState(DEMO_CONFIGS[0].configText);
  const [packet, setPacket] = useState<TestPacket>(DEMO_CONFIGS[0].presets[0].packet);
  const [activeTab, setActiveTab] = useState<ActiveTab>('simulator');
  const [showOnboarding, setShowOnboarding] = useState(true);

  const t = TRANSLATIONS[locale];

  useEffect(() => {
    document.documentElement.lang = locale;
    document.title = t.pageTitle;
    saveLocale(locale);
  }, [locale, t.pageTitle]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      localStorage.setItem('routelens_theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  const parsed = useMemo(() => parseFirewallConfig(configText), [configText]);
  const simulation = useMemo(() => simulatePacket(parsed, packet, locale), [parsed, packet, locale]);
  const findings = useMemo(() => auditConfig(parsed, locale), [parsed, locale]);

  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const totalRules =
    parsed.rules.raw.length + parsed.rules.nat.length + parsed.rules.filter.length;

  const handleSelectDemo = (demo: DemoConfig) => {
    setActiveDemo(demo);
    setConfigText(demo.configText);
    if (demo.presets[0]) {
      setPacket({ ...demo.presets[0].packet });
    }
  };

  const handleProbePacket = (probe: TestPacket) => {
    setPacket({ ...probe });
    setActiveTab('simulator');
  };

  const handleRunScenario = (scenario: HelpScenario) => {
    if (scenario === 'dstnat') {
      const office = DEMO_CONFIGS.find((d) => d.id === 'office')!;
      setActiveDemo(office);
      setConfigText(office.configText);
      const natPreset = office.presets.find((p) => p.id === 'wan-https-nat') ?? office.presets[0];
      setPacket({ ...natPreset.packet });
      setActiveTab('simulator');
    } else if (scenario === 'leaky-audit') {
      const leaky = DEMO_CONFIGS.find((d) => d.id === 'leaky')!;
      setActiveDemo(leaky);
      setConfigText(leaky.configText);
      setPacket({ ...leaky.presets[0].packet });
      setActiveTab('audit');
    } else if (scenario === 'preflight') {
      const defconf = DEMO_CONFIGS.find((d) => d.id === 'defconf')!;
      setActiveDemo(defconf);
      setConfigText(defconf.configText);
      setPacket({ ...defconf.presets[0].packet });
      setActiveTab('preflight');
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-app)] text-[var(--text-primary)] flex flex-col">
      <Header
        locale={locale}
        onChangeLocale={setLocale}
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'light' ? 'dark' : 'light'))}
        activeDemoId={activeDemo.id}
        activeFormat={parsed.format}
        onSelectDemo={handleSelectDemo}
        totalRules={totalRules}
        interfacesCount={parsed.interfaces.length}
        criticalCount={criticalCount}
        warningCount={warningCount}
        onOpenHelp={() => setActiveTab('help')}
      />

      {/* Навигация по режимам (плоские вкладки с нижней линией) */}
      <nav className="bg-[var(--bg-surface)] border-b border-[var(--border-default)]">
        <div className="max-w-7xl w-full mx-auto px-4 flex flex-wrap items-center gap-1">
          <button
            onClick={() => setActiveTab('simulator')}
            className={`inline-flex items-center gap-2 px-3.5 py-2.5 text-sm font-medium border-b-2 -mb-px transition cursor-pointer ${
              activeTab === 'simulator'
                ? 'border-[var(--accent)] text-[var(--text-primary)]'
                : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <Activity className="w-4 h-4" />
            {t.tabSimulator}
          </button>
          <button
            onClick={() => setActiveTab('audit')}
            className={`inline-flex items-center gap-2 px-3.5 py-2.5 text-sm font-medium border-b-2 -mb-px transition cursor-pointer ${
              activeTab === 'audit'
                ? 'border-[var(--accent)] text-[var(--text-primary)]'
                : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <ShieldAlert className="w-4 h-4" />
            {t.tabAudit}
            {findings.length > 0 && (
              <span
                className={`text-[11px] px-1.5 py-0.5 rounded font-mono font-semibold border ${
                  criticalCount > 0
                    ? 'bg-[var(--err-bg)] text-[var(--err-text)] border-[var(--err-border)]'
                    : 'bg-[var(--warn-bg)] text-[var(--warn-text)] border-[var(--warn-border)]'
                }`}
              >
                {findings.length}
              </span>
            )}
          </button>
          <button
            onClick={() => setActiveTab('preflight')}
            className={`inline-flex items-center gap-2 px-3.5 py-2.5 text-sm font-medium border-b-2 -mb-px transition cursor-pointer ${
              activeTab === 'preflight'
                ? 'border-[var(--accent)] text-[var(--text-primary)]'
                : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <GitCompareArrows className="w-4 h-4" />
            {t.tabPreflight}
          </button>
          <button
            onClick={() => setActiveTab('help')}
            className={`inline-flex items-center gap-2 px-3.5 py-2.5 text-sm font-medium border-b-2 -mb-px transition cursor-pointer ${
              activeTab === 'help'
                ? 'border-[var(--accent)] text-[var(--text-primary)]'
                : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <BookOpen className="w-4 h-4" />
            {t.tabHelp}
          </button>
        </div>
      </nav>

      <main className="max-w-7xl w-full mx-auto px-4 py-4 flex-1 flex flex-col gap-4">
        {showOnboarding && activeTab !== 'help' && (
          <div className="bg-[var(--accent-soft)] border border-[var(--accent-border)] rounded-md px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--accent-text)]">
            <div>
              <strong>{t.onboardingTitle}</strong> {t.onboardingText}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setActiveTab('help')}
                className="px-2.5 py-1 rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border border-[var(--accent-border)] text-[var(--accent-text)] font-medium cursor-pointer"
              >
                {t.onboardingOpenHelp}
              </button>
              <button
                type="button"
                onClick={() => setShowOnboarding(false)}
                className="p-1 rounded hover:bg-[var(--bg-hover)] text-[var(--accent-text)] cursor-pointer"
                title={t.onboardingCloseTitle}
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}

        {activeTab === 'simulator' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
            <div className="lg:col-span-5 flex flex-col gap-4">
              <ConfigEditor
                locale={locale}
                value={configText}
                onChange={setConfigText}
                parsed={parsed}
                onReset={() => setConfigText(activeDemo.configText)}
                onClear={() => setConfigText('')}
                onOpenHelp={() => setActiveTab('help')}
              />
              <PacketBuilder
                locale={locale}
                packet={packet}
                onChange={setPacket}
                interfaces={parsed.interfaces}
                presets={activeDemo.presets}
              />
            </div>
            <div className="lg:col-span-7">
              <PacketFlowView locale={locale} result={simulation} />
            </div>
          </div>
        )}

        {activeTab === 'audit' && (
          <AuditPanel locale={locale} findings={findings} onProbePacket={handleProbePacket} />
        )}

        {activeTab === 'preflight' && (
          <PreFlightPanel key={configText} locale={locale} baseline={parsed} />
        )}

        {activeTab === 'help' && (
          <HelpGuidePanel locale={locale} onRunScenario={handleRunScenario} />
        )}
      </main>

      <footer className="border-t border-[var(--border-default)] bg-[var(--bg-surface)]">
        <div className="max-w-7xl mx-auto px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--text-secondary)]">
          <div>
            <span className="font-semibold text-[var(--text-primary)]">RouteLens</span> · {t.footerNote}
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <a
              href="https://github.com/gruzin2552-afk/RouteLens"
              target="_blank"
              rel="noreferrer"
              className="hover:text-[var(--accent)] transition"
            >
              {t.footerStar}
            </a>
            <a
              href="https://github.com/gruzin2552-afk/RouteLens/issues/new"
              target="_blank"
              rel="noreferrer"
              className="hover:text-[var(--accent)] transition"
            >
              {t.footerFeedback}
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
