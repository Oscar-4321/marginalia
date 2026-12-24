-- Safe to run more than once.
create table if not exists books (
  user_id uuid not null references auth.users on delete cascade,
  book_id text not null,
  data jsonb not null,
  primary key (user_id, book_id)
);
create table if not exists lists (
  user_id uuid not null references auth.users on delete cascade,
  list_id text not null,
  data jsonb not null,
  primary key (user_id, list_id)
);
alter table books enable row level security;
alter table lists enable row level security;
grant select, insert, update, delete on books to authenticated;
grant select, insert, update, delete on lists to authenticated;
drop policy if exists "own books" on books;
create policy "own books" on books for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
drop policy if exists "own lists" on lists;
create policy "own lists" on lists for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- Public profiles (usernames and top 5)
create table if not exists profiles (
  user_id uuid primary key references auth.users on delete cascade,
  username text not null unique check (username ~ '^[a-z0-9_]{3,20}$'),
  top5 jsonb not null default '[]'
);
alter table profiles enable row level security;
grant select on profiles to anon, authenticated;
grant insert, update on profiles to authenticated;
drop policy if exists "profiles are public" on profiles;
create policy "profiles are public" on profiles for select to anon, authenticated using (true);
drop policy if exists "add own profile" on profiles;
create policy "add own profile" on profiles for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "edit own profile" on profiles;
create policy "edit own profile" on profiles for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- Reviews, likes, comments, following and activity
alter table profiles add column if not exists reading jsonb not null default '[]';

create table if not exists follows (
  follower uuid not null references profiles(user_id) on delete cascade,
  followee uuid not null references profiles(user_id) on delete cascade,
  primary key (follower, followee)
);
create table if not exists reviews (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references profiles(user_id) on delete cascade,
  book_id text not null,
  book jsonb not null,
  rating numeric,
  body text not null check (char_length(body) between 1 and 5000),
  created_at timestamptz not null default now(),
  unique (user_id, book_id)
);
create table if not exists review_likes (
  review_id uuid not null references reviews(id) on delete cascade,
  user_id uuid not null references profiles(user_id) on delete cascade,
  primary key (review_id, user_id)
);
create table if not exists comments (
  id uuid primary key default gen_random_uuid(),
  review_id uuid not null references reviews(id) on delete cascade,
  user_id uuid not null references profiles(user_id) on delete cascade,
  body text not null check (char_length(body) between 1 and 500),
  created_at timestamptz not null default now()
);
create table if not exists activity (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references profiles(user_id) on delete cascade,
  kind text not null,
  data jsonb not null default '{}',
  created_at timestamptz not null default now()
);

do $$
declare t text;
begin
  foreach t in array array['follows','reviews','review_likes','comments','activity'] loop
    execute format('alter table %I enable row level security', t);
    execute format('grant select on %I to anon, authenticated', t);
    execute format('grant insert, delete on %I to authenticated', t);
    execute format('drop policy if exists "public read" on %I', t);
    execute format('create policy "public read" on %I for select to anon, authenticated using (true)', t);
  end loop;
end $$;
grant update on reviews to authenticated;

drop policy if exists "own follows" on follows;
create policy "own follows" on follows for insert to authenticated with check (auth.uid() = follower);
drop policy if exists "own unfollow" on follows;
create policy "own unfollow" on follows for delete to authenticated using (auth.uid() = follower);

drop policy if exists "write own reviews" on reviews;
create policy "write own reviews" on reviews for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "edit own reviews" on reviews;
create policy "edit own reviews" on reviews for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
drop policy if exists "delete own reviews" on reviews;
create policy "delete own reviews" on reviews for delete to authenticated using (auth.uid() = user_id);

drop policy if exists "like as self" on review_likes;
create policy "like as self" on review_likes for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "unlike as self" on review_likes;
create policy "unlike as self" on review_likes for delete to authenticated using (auth.uid() = user_id);

drop policy if exists "comment as self" on comments;
create policy "comment as self" on comments for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "delete own comments" on comments;
create policy "delete own comments" on comments for delete to authenticated using (auth.uid() = user_id);

drop policy if exists "log own activity" on activity;
create policy "log own activity" on activity for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "delete own activity" on activity;
create policy "delete own activity" on activity for delete to authenticated using (auth.uid() = user_id);

-- Privacy: public/private profiles and lists, top 5 likes
alter table profiles add column if not exists is_public boolean not null default true;
alter table lists add column if not exists is_public boolean not null default false;

drop policy if exists "profiles are public" on profiles;
drop policy if exists "profiles visible" on profiles;
create policy "profiles visible" on profiles for select to anon, authenticated
  using (is_public or auth.uid() = user_id);

grant select on lists to anon;
drop policy if exists "public lists" on lists;
create policy "public lists" on lists for select to anon, authenticated
  using (is_public and exists (select 1 from profiles p where p.user_id = lists.user_id));

-- activity is only visible when the person's profile is visible
drop policy if exists "public read" on activity;
create policy "public read" on activity for select to anon, authenticated
  using (exists (select 1 from profiles p where p.user_id = activity.user_id));

create table if not exists top5_likes (
  profile_id uuid not null references profiles(user_id) on delete cascade,
  user_id uuid not null references profiles(user_id) on delete cascade,
  primary key (profile_id, user_id),
  check (profile_id <> user_id)
);
alter table top5_likes enable row level security;
grant select on top5_likes to anon, authenticated;
grant insert, delete on top5_likes to authenticated;
drop policy if exists "public read" on top5_likes;
create policy "public read" on top5_likes for select to anon, authenticated using (true);
drop policy if exists "like a top 5" on top5_likes;
create policy "like a top 5" on top5_likes for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "unlike a top 5" on top5_likes;
create policy "unlike a top 5" on top5_likes for delete to authenticated using (auth.uid() = user_id);

-- Saved lists (other readers' public lists that you bookmark)
create table if not exists saved_lists (
  user_id uuid not null references profiles(user_id) on delete cascade,
  list_id text not null,
  owner text not null,
  primary key (user_id, list_id)
);
alter table saved_lists enable row level security;
grant select, insert, delete on saved_lists to authenticated;
drop policy if exists "own saved lists" on saved_lists;
create policy "own saved lists" on saved_lists for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- Profile bio
alter table profiles add column if not exists bio text not null default '' check (char_length(bio) <= 280);

-- Reports on reviews and comments (you read these in the Supabase Table Editor)
create table if not exists reports (
  reporter uuid not null references profiles(user_id) on delete cascade,
  kind text not null check (kind in ('review', 'comment')),
  target_id uuid not null,
  reason text not null default '' check (char_length(reason) <= 500),
  created_at timestamptz not null default now(),
  primary key (reporter, kind, target_id)
);
alter table reports enable row level security;
grant insert on reports to authenticated;
drop policy if exists "send reports" on reports;
create policy "send reports" on reports for insert to authenticated with check (auth.uid() = reporter);

-- Lets a signed-in user delete their own account and everything attached to it
create or replace function public.delete_my_account() returns void
language sql security definer set search_path = public, auth as $$
  delete from auth.users where id = auth.uid();
$$;
revoke all on function public.delete_my_account() from public, anon;
grant execute on function public.delete_my_account() to authenticated;

-- Cover choices that stay with you even for books not in your library
alter table profiles add column if not exists covers jsonb not null default '{}';

-- Remove old Goings-on posts that announced lists which are not public
delete from activity a
where a.kind = 'list'
  and not exists (
    select 1 from lists l
    where l.user_id = a.user_id and l.is_public and l.data->>'name' = a.data->>'name');

-- Friends who rated this: ratings from people you follow (public profiles that share ratings)
alter table profiles add column if not exists share_ratings boolean not null default true;
create or replace function public.friend_ratings(book text)
returns table (username text, rating numeric)
language sql stable security definer set search_path = '' as $$
  select r.username, r.rating from (
    select p.username,
      case when jsonb_typeof(b.data->'rating') = 'number' then (b.data->>'rating')::numeric end as rating
    from public.follows f
    join public.profiles p on p.user_id = f.followee
    join public.books b on b.user_id = f.followee and b.book_id = book
    where f.follower = auth.uid() and p.is_public and p.share_ratings
  ) r
  where r.rating > 0 and r.rating <= 5
  order by r.rating desc, r.username
  limit 50;
$$;
revoke all on function public.friend_ratings(text) from public, anon;
grant execute on function public.friend_ratings(text) to authenticated;

-- Notifications: written only by the database itself when someone follows you, likes or comments
create table if not exists notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references profiles(user_id) on delete cascade,
  actor uuid not null references profiles(user_id) on delete cascade,
  kind text not null check (kind in ('follow', 'like', 'comment', 'top5')),
  review_id uuid references reviews(id) on delete cascade,
  comment_id uuid references comments(id) on delete cascade,
  read boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists notifications_recent on notifications (user_id, created_at desc);
-- Liking or following repeatedly only ever sends one notification
create unique index if not exists notifications_once on notifications
  (user_id, actor, kind, coalesce(review_id, '00000000-0000-0000-0000-000000000000'::uuid)) where kind <> 'comment';
alter table notifications enable row level security;
revoke all on notifications from anon, authenticated;
grant select on notifications to authenticated;
grant update (read) on notifications to authenticated;
drop policy if exists "read own notifications" on notifications;
create policy "read own notifications" on notifications for select to authenticated using (auth.uid() = user_id);
drop policy if exists "mark own notifications" on notifications;
create policy "mark own notifications" on notifications for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

create or replace function public.add_notification() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if tg_table_name = 'follows' then
    insert into public.notifications (user_id, actor, kind)
      select new.followee, new.follower, 'follow' where new.followee <> new.follower on conflict do nothing;
  elsif tg_table_name = 'top5_likes' then
    insert into public.notifications (user_id, actor, kind) values (new.profile_id, new.user_id, 'top5') on conflict do nothing;
  elsif tg_table_name = 'review_likes' then
    insert into public.notifications (user_id, actor, kind, review_id)
      select r.user_id, new.user_id, 'like', r.id from public.reviews r
      where r.id = new.review_id and r.user_id <> new.user_id on conflict do nothing;
  elsif tg_table_name = 'comments' then
    insert into public.notifications (user_id, actor, kind, review_id, comment_id)
      select r.user_id, new.user_id, 'comment', r.id, new.id from public.reviews r
      where r.id = new.review_id and r.user_id <> new.user_id;
  end if;
  return new;
end $$;
revoke all on function public.add_notification() from public, anon, authenticated;
do $$
declare t text;
begin
  foreach t in array array['follows','review_likes','comments','top5_likes'] loop
    execute format('drop trigger if exists notify on %I', t);
    execute format('create trigger notify after insert on %I for each row execute function public.add_notification()', t);
  end loop;
end $$;

-- Reviews can be marked as containing spoilers
alter table reviews add column if not exists spoiler boolean not null default false;

-- Yearly reading goals (private to each reader)
create table if not exists goals (
  user_id uuid not null references auth.users on delete cascade,
  year int not null check (year between 2000 and 2200),
  target int not null check (target between 1 and 9999),
  primary key (user_id, year)
);
alter table goals enable row level security;
revoke all on goals from anon, authenticated;
grant select, insert, update, delete on goals to authenticated;
drop policy if exists "own goals" on goals;
create policy "own goals" on goals for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- Margin notes: thoughts pinned to a page. Private unless the reader makes them public
create table if not exists margin_notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references profiles(user_id) on delete cascade,
  book_id text not null,
  book jsonb not null,
  mark text not null default 'thought' check (mark in ('thought', 'love', 'surprise', 'question')),
  page int check (page between 1 and 99999),
  page_end int check (page_end between 1 and 99999),
  place text not null default '' check (char_length(place) <= 40),
  total int,
  quote text not null default '' check (char_length(quote) <= 300),
  body text not null default '' check (char_length(body) <= 1000),
  is_public boolean not null default false,
  created_at timestamptz not null default now(),
  check (body <> '' or quote <> '')
);
create index if not exists margin_notes_mine on margin_notes (user_id, created_at desc);
create index if not exists margin_notes_public on margin_notes (book_id) where is_public;
alter table margin_notes enable row level security;
revoke all on margin_notes from anon, authenticated;
grant select on margin_notes to anon, authenticated;
grant insert, update, delete on margin_notes to authenticated;
-- Others only see a note if it is public and its writer's profile is public too
drop policy if exists "read margin notes" on margin_notes;
create policy "read margin notes" on margin_notes for select to anon, authenticated
  using (auth.uid() = user_id or (is_public and exists (select 1 from profiles p where p.user_id = margin_notes.user_id and p.is_public)));
drop policy if exists "add own margin notes" on margin_notes;
create policy "add own margin notes" on margin_notes for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "edit own margin notes" on margin_notes;
create policy "edit own margin notes" on margin_notes for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
drop policy if exists "delete own margin notes" on margin_notes;
create policy "delete own margin notes" on margin_notes for delete to authenticated using (auth.uid() = user_id);

-- Margin notes can be reported too
alter table reports drop constraint if exists reports_kind_check;
alter table reports add constraint reports_kind_check check (kind in ('review', 'comment', 'note'));

-- Margin notes can be pinned to a profile and marked as spoilers
alter table margin_notes add column if not exists pinned boolean not null default false;
alter table margin_notes add column if not exists spoiler boolean not null default false;

-- Blocking: hides two readers from each other while signed in
create table if not exists blocks (
  blocker uuid not null references profiles(user_id) on delete cascade,
  blocked uuid not null references profiles(user_id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (blocker, blocked),
  check (blocker <> blocked)
);
create index if not exists blocks_blocked on blocks (blocked);
alter table blocks enable row level security;
revoke all on blocks from anon, authenticated;
grant select, insert, delete on blocks to authenticated;
drop policy if exists "own blocks" on blocks;
create policy "own blocks" on blocks for all to authenticated
  using (auth.uid() = blocker) with check (auth.uid() = blocker);

-- Is there a block, in either direction, between the signed-in reader and this one?
create or replace function public.blocked_with(other uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.blocks b
    where (b.blocker = auth.uid() and b.blocked = other) or (b.blocker = other and b.blocked = auth.uid()));
$$;
revoke all on function public.blocked_with(uuid) from public;
grant execute on function public.blocked_with(uuid) to anon, authenticated;

create or replace function public.my_blocks() returns table (user_id uuid, username text)
language sql stable security definer set search_path = '' as $$
  select p.user_id, p.username from public.blocks b join public.profiles p on p.user_id = b.blocked
  where b.blocker = auth.uid() order by p.username;
$$;
revoke all on function public.my_blocks() from public, anon;
grant execute on function public.my_blocks() to authenticated;

-- Blocking ends any follows between the two, and clears their notifications to each other
create or replace function public.after_block() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  delete from public.follows f where (f.follower = new.blocker and f.followee = new.blocked) or (f.follower = new.blocked and f.followee = new.blocker);
  delete from public.notifications n where (n.user_id = new.blocker and n.actor = new.blocked) or (n.user_id = new.blocked and n.actor = new.blocker);
  return new;
end $$;
revoke all on function public.after_block() from public, anon, authenticated;
drop trigger if exists tidy_up on blocks;
create trigger tidy_up after insert on blocks for each row execute function public.after_block();

-- Lists, activity and margin notes already follow the profile rule, so they are hidden too
drop policy if exists "profiles visible" on profiles;
create policy "profiles visible" on profiles for select to anon, authenticated
  using (auth.uid() = user_id or (is_public and not public.blocked_with(user_id)));
drop policy if exists "public read" on reviews;
create policy "public read" on reviews for select to anon, authenticated using (not public.blocked_with(user_id));
drop policy if exists "public read" on comments;
create policy "public read" on comments for select to anon, authenticated using (not public.blocked_with(user_id));
drop policy if exists "own follows" on follows;
create policy "own follows" on follows for insert to authenticated
  with check (auth.uid() = follower and not public.blocked_with(followee));
drop policy if exists "like as self" on review_likes;
create policy "like as self" on review_likes for insert to authenticated
  with check (auth.uid() = user_id and exists (select 1 from reviews r where r.id = review_id));
drop policy if exists "comment as self" on comments;
create policy "comment as self" on comments for insert to authenticated
  with check (auth.uid() = user_id and exists (select 1 from reviews r where r.id = review_id));
drop policy if exists "like a top 5" on top5_likes;
create policy "like a top 5" on top5_likes for insert to authenticated
  with check (auth.uid() = user_id and not public.blocked_with(profile_id));
