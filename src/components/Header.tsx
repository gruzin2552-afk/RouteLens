import { ShieldCheck, Lock, HelpCircle, Globe, Star } from 'lucide-react';
import { DEMO_CONFIGS, type DemoConfig } from '../engine/demos';
import { FORMAT_LABELS } from '../engine/parseAny';
import type { FirewallFormat } from '../engine/types';
import { TRANSLATIONS, type Locale } from '../i18n';

interface HeaderProps {
  locale: Locale;
  onChangeLocale: (locale: Locale) => void;
  activeDemoId: string;
  activeFormat: FirewallFormat;
  onSelectDemo: (demo: DemoConfig) => void;
  totalRules: number;
  interfacesCount: number;
  criticalCount: number;
  warningCount: number;
  onOpenHelp: () => void;
}

export function Header({
  locale,
  onChangeLocale,
  activeDemoId,
  activeFormat,
  onSelectDemo,
  totalRules,
  interfacesCount,
  criticalCount,
  warningCount,
  onOpenHelp,
}: HeaderProps) {
  const t = TRANSLATIONS[locale];
  return (
    <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-20">
      <div className="max-w-7xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="text-lg font-bold tracking-tight text-slate-100">RouteLens</h1>
              <span className="inline-flex items-center text-[11px] font-mono font-semibold px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                {FORMAT_LABELS[activeFormat]}
              </span>
              <span className="inline-flex items-center gap-1 text-[11px] font-medium px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                <Lock className="w-3 h-3" />
                {t.localBadge}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              {t.headerSubtitle} · {totalRules} {t.rulesWord} · {interfacesCount} {t.ifacesWord}
              {criticalCount > 0 && (
                <span className="ml-2 text-rose-400 font-medium">● {criticalCount} {t.critShort}</span>
              )}
              {warningCount > 0 && (
                <span className="ml-2 text-amber-400 font-medium">● {warningCount} {t.warnShort}</span>
              )}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-500 mr-1">{t.demosLabel}</span>
          {DEMO_CONFIGS.map((demo) => {
            const active = demo.id === activeDemoId;
            const badgeCls =
              demo.badgeColor === 'emerald'
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                : demo.badgeColor === 'amber'
                ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                : 'bg-rose-500/15 text-rose-300 border-rose-500/30';
            return (
              <button
                key={demo.id}
                onClick={() => onSelectDemo(demo)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition flex items-center gap-2 cursor-pointer ${
                  active
                    ? 'bg-slate-800 border-cyan-500/60 text-white shadow-sm'
                    : 'bg-slate-900 border-slate-700/80 text-slate-300 hover:bg-slate-800'
                }`}
              >
                <span>{locale === 'en' ? demo.nameEn : demo.name}</span>
                <span className={`text-[10px] px-1.5 py-0.5 rounded border ${badgeCls}`}>
                  {locale === 'en' ? demo.badgeEn : demo.badge}
                </span>
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => onChangeLocale(locale === 'ru' ? 'en' : 'ru')}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-mono font-semibold border bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800 transition cursor-pointer"
            title="Switch language / Переключить язык"
          >
            <Globe className="w-3.5 h-3.5 text-cyan-400" />
            <span className={locale === 'ru' ? 'text-cyan-300' : 'text-slate-500'}>RU</span>
            <span className="text-slate-600">|</span>
            <span className={locale === 'en' ? 'text-cyan-300' : 'text-slate-500'}>EN</span>
          </button>
          <button
            type="button"
            onClick={onOpenHelp}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border bg-cyan-500/10 border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/20 transition cursor-pointer"
            title={t.helpButton}
          >
            <HelpCircle className="w-3.5 h-3.5" />
            {t.helpButton}
          </button>
          <a
            href="https://github.com/gruzin2552-afk/RouteLens"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800 hover:border-amber-500/50 transition"
            title={t.githubButtonTitle}
          >
            <Star className="w-3.5 h-3.5 text-amber-400" />
            GitHub
          </a>
        </div>
      </div>
    </header>
  );
}
