import { ShieldCheck, Lock, HelpCircle, Globe, Star, Sun, Moon } from 'lucide-react';
import { DEMO_CONFIGS, type DemoConfig } from '../engine/demos';
import { FORMAT_LABELS } from '../engine/parseAny';
import type { FirewallFormat } from '../engine/types';
import { TRANSLATIONS, type Locale } from '../i18n';

interface HeaderProps {
  locale: Locale;
  onChangeLocale: (locale: Locale) => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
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
  theme,
  onToggleTheme,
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
    <header className="border-b border-[var(--border-default)] bg-[var(--bg-surface)] sticky top-0 z-20">
      <div className="max-w-7xl mx-auto px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-md bg-[var(--bg-subtle)] border border-[var(--border-default)] flex items-center justify-center text-[var(--accent)]">
            <ShieldCheck className="w-4.5 h-4.5" />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="text-base font-bold tracking-tight text-[var(--text-primary)]">RouteLens</h1>
              <span className="inline-flex items-center text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-[var(--accent-soft)] text-[var(--accent-text)] border border-[var(--accent-border)]">
                {FORMAT_LABELS[activeFormat]}
              </span>
              <span className="inline-flex items-center gap-1 text-[10px] font-mono font-medium px-1.5 py-0.5 rounded bg-[var(--bg-subtle)] text-[var(--text-secondary)] border border-[var(--border-default)]">
                <Lock className="w-2.5 h-2.5" />
                {t.localBadge}
              </span>
            </div>
            <p className="text-[11px] text-[var(--text-secondary)]">
              {t.headerSubtitle} · {totalRules} {t.rulesWord} · {interfacesCount} {t.ifacesWord}
              {criticalCount > 0 && (
                <span className="ml-2 text-[var(--err-text)] font-semibold">● {criticalCount} {t.critShort}</span>
              )}
              {warningCount > 0 && (
                <span className="ml-2 text-[var(--warn-text)] font-semibold">● {warningCount} {t.warnShort}</span>
              )}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            className="inline-flex flex-wrap items-center rounded-md border border-[var(--border-default)] bg-[var(--bg-subtle)] overflow-hidden divide-x divide-[var(--border-default)]"
            role="group"
            aria-label={t.demosLabel}
          >
            {DEMO_CONFIGS.map((demo) => {
              const active = demo.id === activeDemoId;
              const dotCls =
                demo.badgeColor === 'emerald'
                  ? 'bg-[var(--ok-solid)]'
                  : demo.badgeColor === 'amber'
                  ? 'bg-[var(--warn-solid)]'
                  : 'bg-[var(--err-solid)]';
              return (
                <button
                  key={demo.id}
                  onClick={() => onSelectDemo(demo)}
                  title={`${locale === 'en' ? demo.nameEn : demo.name} — ${locale === 'en' ? demo.badgeEn : demo.badge}`}
                  className={`px-2.5 py-1.5 text-xs font-medium transition flex items-center gap-1.5 cursor-pointer ${
                    active
                      ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] font-semibold'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} />
                  <span>{locale === 'en' ? demo.nameEn : demo.name}</span>
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => onChangeLocale(locale === 'ru' ? 'en' : 'ru')}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded-md text-xs font-mono font-semibold border bg-[var(--bg-surface)] border-[var(--border-default)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] transition cursor-pointer"
            title="Switch language / Переключить язык"
          >
            <Globe className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
            <span className={locale === 'ru' ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]'}>RU</span>
            <span className="text-[var(--border-default)]">|</span>
            <span className={locale === 'en' ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]'}>EN</span>
          </button>

          <button
            type="button"
            onClick={onToggleTheme}
            className="inline-flex items-center justify-center p-1.5 rounded-md border bg-[var(--bg-surface)] border-[var(--border-default)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] transition cursor-pointer"
            title={theme === 'light' ? (locale === 'en' ? 'Switch to dark theme' : 'Тёмная тема') : (locale === 'en' ? 'Switch to light theme' : 'Светлая тема')}
          >
            {theme === 'light' ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}
          </button>

          <button
            type="button"
            onClick={onOpenHelp}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium border bg-[var(--bg-surface)] border-[var(--border-default)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition cursor-pointer"
            title={t.helpButton}
          >
            <HelpCircle className="w-3.5 h-3.5 text-[var(--accent)]" />
            {t.helpButton}
          </button>

          <a
            href="https://github.com/gruzin2552-afk/RouteLens"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium border bg-[var(--bg-surface)] border-[var(--border-default)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition"
            title={t.githubButtonTitle}
          >
            <Star className="w-3.5 h-3.5 text-[var(--warn-solid)]" />
            GitHub
          </a>
        </div>
      </div>
    </header>
  );
}
