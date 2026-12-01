-- ПАЛЕОМИР: схема Supabase
-- Выполнить целиком в Supabase -> SQL Editor -> New query -> Run.
-- В Supabase Auth отключите Confirm email (Authentication -> Providers -> Email -> Confirm email OFF).
-- Регистрация идёт через технический адрес username@users.paleomir.invalid; реальная почта не используется.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  role text not null default 'member' check (role in ('owner','moderator','member')),
  created_at timestamptz not null default now()
);

create table if not exists public.site_settings (
  singleton boolean primary key default true check (singleton),
  owner_id uuid unique references auth.users(id),
  created_at timestamptz not null default now()
);

create table if not exists public.topics (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null references auth.users(id) on delete restrict,
  title text not null check (char_length(title) between 1 and 140),
  section text not null check (section in ('Общие обсуждения','Палеозой','Мезозой','Кайнозой')),
  body text not null check (char_length(body) between 1 and 12000),
  created_at timestamptz not null default now()
);

create table if not exists public.comments (
  id uuid primary key default gen_random_uuid(),
  topic_id uuid not null references public.topics(id) on delete cascade,
  author_id uuid not null references auth.users(id) on delete restrict,
  body text not null check (char_length(body) between 1 and 5000),
  created_at timestamptz not null default now()
);

create table if not exists public.topic_likes (
  topic_id uuid not null references public.topics(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key(topic_id,user_id)
);

create table if not exists public.articles (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null references auth.users(id) on delete restrict,
  title text not null check (char_length(title) between 1 and 140),
  description text not null check (char_length(description) between 1 and 20000),
  image_url text,
  status text not null default 'pending' check (status in ('pending','published','rejected')),
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  created_at timestamptz not null default now(),
  constraint article_image_http check (image_url is null or image_url ~* '^https?://')
);

-- При регистрации профиль создаётся автоматически. Первый профиль получает роль owner.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
declare uname text;
begin
  uname := lower(coalesce(new.raw_user_meta_data->>'username',''));
  if uname !~ '^[a-zA-Z0-9_]{3,24}$' then
    raise exception 'Invalid username';
  end if;

  insert into public.profiles(id, username, role)
  values(new.id, uname, 'member');

  insert into public.site_settings(singleton, owner_id)
  values(true, new.id)
  on conflict (singleton) do nothing;

  if exists(select 1 from public.site_settings where singleton=true and owner_id=new.id) then
    update public.profiles set role='owner' where id=new.id;
  end if;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_paleomir on auth.users;
create trigger on_auth_user_created_paleomir
after insert on auth.users
for each row execute procedure public.handle_new_user();

create or replace function public.current_role()
returns text language sql stable security definer set search_path=public
as $$
  select role from public.profiles where id=auth.uid()
$$;

create or replace function public.is_moderator()
returns boolean language sql stable security definer set search_path=public
as $$
  select coalesce(public.current_role() in ('owner','moderator'), false)
$$;

create or replace function public.is_owner()
returns boolean language sql stable security definer set search_path=public
as $$
  select coalesce(public.current_role()='owner', false)
$$;

-- Только неизменяемый владелец сайта может выдавать/снимать права модератора.
create or replace function public.set_moderator(target_username text, make_moderator boolean)
returns void language plpgsql security definer set search_path=public
as $$
declare target_id uuid;
begin
  if not public.is_owner() then
    raise exception 'Only the permanent site owner can manage moderators';
  end if;
  select id into target_id from public.profiles where username=lower(trim(target_username));
  if target_id is null then raise exception 'User not found'; end if;
  if exists(select 1 from public.site_settings where owner_id=target_id) then
    raise exception 'The permanent owner role cannot be changed';
  end if;
  update public.profiles
    set role=case when make_moderator then 'moderator' else 'member' end
    where id=target_id;
end;
$$;

alter table public.profiles enable row level security;
alter table public.site_settings enable row level security;
alter table public.topics enable row level security;
alter table public.comments enable row level security;
alter table public.topic_likes enable row level security;
alter table public.articles enable row level security;

drop policy if exists "profiles readable" on public.profiles;
create policy "profiles readable" on public.profiles for select using (true);

drop policy if exists "topics readable" on public.topics;
create policy "topics readable" on public.topics for select using (true);
drop policy if exists "signed in can create topics" on public.topics;
create policy "signed in can create topics" on public.topics for insert to authenticated with check (author_id=auth.uid());
drop policy if exists "authors and moderators update topics" on public.topics;
create policy "authors and moderators update topics" on public.topics for update to authenticated using (author_id=auth.uid() or public.is_moderator()) with check (author_id=auth.uid() or public.is_moderator());
drop policy if exists "authors and moderators delete topics" on public.topics;
create policy "authors and moderators delete topics" on public.topics for delete to authenticated using (author_id=auth.uid() or public.is_moderator());

drop policy if exists "comments readable" on public.comments;
create policy "comments readable" on public.comments for select using (true);
drop policy if exists "signed in can comment" on public.comments;
create policy "signed in can comment" on public.comments for insert to authenticated with check (author_id=auth.uid());
drop policy if exists "comment authors or moderators delete" on public.comments;
create policy "comment authors or moderators delete" on public.comments for delete to authenticated using (author_id=auth.uid() or public.is_moderator());

drop policy if exists "likes readable" on public.topic_likes;
create policy "likes readable" on public.topic_likes for select using (true);
drop policy if exists "users manage own likes" on public.topic_likes;
create policy "users manage own likes" on public.topic_likes for insert to authenticated with check (user_id=auth.uid());
drop policy if exists "users remove own likes" on public.topic_likes;
create policy "users remove own likes" on public.topic_likes for delete to authenticated using (user_id=auth.uid());
drop policy if exists "users update own likes" on public.topic_likes;
create policy "users update own likes" on public.topic_likes for update to authenticated using (user_id=auth.uid()) with check (user_id=auth.uid());

drop policy if exists "published articles and own submissions visible" on public.articles;
create policy "published articles and own submissions visible" on public.articles for select using (status='published' or author_id=auth.uid() or public.is_moderator());
drop policy if exists "signed in can submit articles" on public.articles;
create policy "signed in can submit articles" on public.articles for insert to authenticated with check (author_id=auth.uid() and status='pending');
drop policy if exists "moderators review articles" on public.articles;
create policy "moderators review articles" on public.articles for update to authenticated using (public.is_moderator()) with check (public.is_moderator());
drop policy if exists "moderators delete articles" on public.articles;
create policy "moderators delete articles" on public.articles for delete to authenticated using (public.is_moderator());

grant usage on schema public to anon, authenticated;
grant select on public.profiles, public.topics, public.comments, public.topic_likes, public.articles to anon, authenticated;
grant insert, update, delete on public.topics, public.comments, public.topic_likes to authenticated;
grant insert, update, delete on public.articles to authenticated;
grant select on public.site_settings to authenticated;
grant execute on function public.set_moderator(text,boolean) to authenticated;
grant execute on function public.current_role() to anon, authenticated;
grant execute on function public.is_moderator() to anon, authenticated;
grant execute on function public.is_owner() to anon, authenticated;

-- Важно: НЕ публикуйте service_role key в HTML. Нужен только Project URL и anon/public key.
