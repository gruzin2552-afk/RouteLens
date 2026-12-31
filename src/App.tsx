import { useMemo, useState } from 'react';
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

type ActiveTab = 'simulator' | 'audit' | 'preflight' | 'help';

export function App() {
  const [activeDemo, setActiveDemo] = useState<DemoConfig>(DEMO_CONFIGS[0]);
  const [configText, setConfigText] = useState(DEMO_CONFIGS[0].configText);
  const [packet, setPacket] = useState<TestPacket>(DEMO_CONFIGS[0].presets[0].packet);
  const [activeTab, setActiveTab] = useState<ActiveTab>('simulator');
  const [showOnboarding, setShowOnboarding] = useState(true);

  const parsed = useMemo(() => parseFirewallConfig(configText), [configText]);
  const simulation = useMemo(() => simulatePacket(parsed, packet), [parsed, packet]);
  const findings = useMemo(() => auditConfig(parsed), [parsed]);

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
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <Header
        activeDemoId={activeDemo.id}
        activeFormat={parsed.format}
        onSelectDemo={handleSelectDemo}
        totalRules={totalRules}
        interfacesCount={parsed.interfaces.length}
        criticalCount={criticalCount}
        warningCount={warningCount}
        onOpenHelp={() => setActiveTab('help')}
      />

      <main className="max-w-7xl w-full mx-auto px-4 py-5 flex-1 flex flex-col gap-4">
        {showOnboarding && activeTab !== 'help' && (
          <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-cyan-100">
            <div>
              <strong>Впервые здесь?</strong> 1) Выбери демо-конфиг сверху → 2) Нажми любой пресет пакета слева → 3) Смотри пошаговый разбор справа.
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setActiveTab('help')}
                className="px-2.5 py-1 rounded-md bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 font-medium cursor-pointer"
              >
                Открыть подробную инструкцию
              </button>
              <button
                type="button"
                onClick={() => setShowOnboarding(false)}
                className="p-1 rounded hover:bg-slate-800/60 text-cyan-300 cursor-pointer"
                title="Скрыть подсказку"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
        {/* Навигация по режимам */}
        <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
          <button
            onClick={() => setActiveTab('simulator')}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition cursor-pointer ${
              activeTab === 'simulator'
                ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Activity className="w-4 h-4" />
            Симулятор пакета
          </button>
          <button
            onClick={() => setActiveTab('audit')}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition cursor-pointer ${
              activeTab === 'audit'
                ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <ShieldAlert className="w-4 h-4" />
            Аудит безопасности
            {findings.length > 0 && (
              <span
                className={`text-[11px] px-1.5 py-0.5 rounded-full font-mono ${
                  criticalCount > 0
                    ? 'bg-rose-500/20 text-rose-300'
                    : 'bg-amber-500/20 text-amber-300'
                }`}
              >
                {findings.length}
              </span>
            )}
          </button>
          <button
            onClick={() => setActiveTab('preflight')}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition cursor-pointer ${
              activeTab === 'preflight'
                ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <GitCompareArrows className="w-4 h-4" />
            Pre-Flight: Что сломается?
          </button>
          <button
            onClick={() => setActiveTab('help')}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition cursor-pointer ${
              activeTab === 'help'
                ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <BookOpen className="w-4 h-4" />
            Инструкция
          </button>
        </div>

        {activeTab === 'simulator' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
            <div className="lg:col-span-5 flex flex-col gap-4">
              <ConfigEditor
                value={configText}
                onChange={setConfigText}
                parsed={parsed}
                onReset={() => setConfigText(activeDemo.configText)}
                onClear={() => setConfigText('')}
                onOpenHelp={() => setActiveTab('help')}
              />
              <PacketBuilder
                packet={packet}
                onChange={setPacket}
                interfaces={parsed.interfaces}
                presets={activeDemo.presets}
              />
            </div>
            <div className="lg:col-span-7">
              <PacketFlowView result={simulation} />
            </div>
          </div>
        )}

        {activeTab === 'audit' && (
          <AuditPanel findings={findings} onProbePacket={handleProbePacket} />
        )}

        {activeTab === 'preflight' && (
          <PreFlightPanel key={configText} baseline={parsed} />
        )}

        {activeTab === 'help' && (
          <HelpGuidePanel onRunScenario={handleRunScenario} />
        )}
      </main>
    </div>
  );
}
