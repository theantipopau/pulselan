interface PlaceholderPageProps {
  title: string;
  description: string;
}

export function PlaceholderPage({ title, description }: PlaceholderPageProps) {
  return (
    <section className="glass-panel flex min-h-[420px] items-center justify-center p-8">
      <div className="max-w-2xl text-center">
        <div className="metric-label">Planned stage</div>
        <h3 className="mt-3 font-display text-4xl font-semibold text-text">{title}</h3>
        <p className="mt-4 text-sm leading-7 text-muted">{description}</p>
      </div>
    </section>
  );
}
