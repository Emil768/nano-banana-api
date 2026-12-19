-- Run in Supabase SQL Editor before deploying the API.
create table if not exists public.http_request_metrics (
  id uuid primary key,
  recorded_at timestamptz not null,
  method text not null,
  route text not null,
  status integer check (status between 100 and 599),
  interrupted boolean not null,
  timed_out boolean not null,
  duration_ms integer not null check (duration_ms >= 0)
);
create index if not exists http_request_metrics_recorded_at_idx
  on public.http_request_metrics (recorded_at);
alter table public.http_request_metrics enable row level security;
revoke all on public.http_request_metrics from public, anon, authenticated;
grant select, insert on public.http_request_metrics to service_role;

create or replace function public.http_request_stats(p_from timestamptz, p_to timestamptz)
returns jsonb
language sql stable security invoker set search_path = public
as $$
  with aggregates as (
    select method, route,
      grouping(method) = 1 as is_total,
      count(*) as requests,
      count(*) filter (where status between 200 and 299 and not interrupted) as successful,
      count(*) filter (where status between 300 and 399) as redirects,
      count(*) filter (where status between 400 and 499) as errors_4xx,
      count(*) filter (where status = 429) as errors_429,
      count(*) filter (where status between 500 and 599) as errors_5xx,
      count(*) filter (where timed_out) as timeouts,
      count(*) filter (where interrupted) as interrupted,
      round(avg(duration_ms), 2) as avg_ms,
      round((percentile_cont(0.95) within group (order by duration_ms))::numeric, 2) as p95_ms
    from public.http_request_metrics
    where recorded_at >= p_from and recorded_at < p_to
    group by grouping sets ((method, route), ())
  ), payload as (
    select method, route, is_total, to_jsonb(aggregates) - 'is_total' as metrics
    from aggregates
  )
  select jsonb_build_object(
    'totals', (select metrics - 'method' - 'route' from payload where is_total),
    'routes', coalesce((select jsonb_agg(metrics order by method, route) from payload where not is_total), '[]'::jsonb)
  );
$$;
revoke all on function public.http_request_stats(timestamptz, timestamptz) from public, anon, authenticated;
grant execute on function public.http_request_stats(timestamptz, timestamptz) to service_role;
