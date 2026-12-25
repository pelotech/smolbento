use crate::testutil::*;

/// `a1` in `state`, with these folders added by `bento mount`; `<cwd>/data` exists.
fn env(state: &str, added: &[String]) -> (TestEnv, String) {
    let t = test_env(&[]);
    let data = t.ctx.cwd.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let data = data.canonicalize().unwrap().display().to_string();
    let added: Vec<String> = added.iter().map(|m| m.replace("DATA", &data)).collect();
    let label = serde_json::to_string(&added).unwrap();
    t.sandbox(
        "a1",
        state,
        &[("sbx.mounts", &label), ("sbx.workspaces", r#"["/w/proj"]"#)],
    );
    (t, data)
}

fn changes(t: &TestEnv) -> Vec<String> {
    let is = |l: &String| l.contains("machine mount") || l.contains("sbx.mounts=");
    t.calls().into_iter().filter(is).collect()
}

#[test]
fn mount_adds_the_folder_live_and_records_it() {
    let (mut t, data) = env("running", &["/old:/opt/old:ro".into()]);
    t.sbt(&["mount", "a1", "data:/opt/data:ro"]).unwrap();
    assert_eq!(
        changes(&t),
        [
            format!("machine mount add -n sbx-a1 -v {data}:/opt/data:ro"),
            format!(
                "machine update -n sbx-a1 --label \
                 sbx.mounts=[\"/old:/opt/old:ro\",\"{data}:/opt/data:ro\"]"
            ),
        ]
    );
    assert!(t.stdout().contains("Mounted"), "{}", t.stdout());
}

#[test]
fn a_folder_defaults_to_its_own_path_read_write() {
    for spec in ["data", "./x/../data", "data:rw"] {
        let (mut t, data) = env("running", &[]);
        std::fs::create_dir(t.ctx.cwd.join("x")).unwrap();
        t.sbt(&["mount", "a1", spec]).unwrap();
        assert_eq!(
            changes(&t)[0],
            format!("machine mount add -n sbx-a1 -v {data}:{data}"),
            "{spec}"
        );
    }
}

#[test]
fn mounting_again_changes_nothing_and_another_folder_there_is_refused() {
    let (mut t, _) = env("stopped", &["DATA:/opt/data".into()]);
    t.sbt(&["mount", "a1", "data:/opt/data"]).unwrap();
    assert!(t.stdout().contains("already mounted"), "{}", t.stdout());
    // Also with another mode, and over a workspace from create.
    for spec in ["data:/opt/data:ro", "data:/w/proj"] {
        let err = t.sbt_err(&["mount", "a1", spec]);
        assert!(err.contains("a1 already has"), "{spec}: {err}");
    }
    assert!(changes(&t).is_empty(), "{:?}", changes(&t));
}

/// A stopped sandbox starts, which adds the recorded mounts before anything runs in it.
#[test]
fn a_start_adds_recorded_mounts_first() {
    let (mut t, data) = env("stopped", &["DATA:/opt/a:ro".into()]);
    t.sbt(&["start", "a1"]).unwrap();
    let calls = t.calls();
    let at = |what: &str| calls.iter().position(|l| l.starts_with(what)).unwrap();
    let add = at(&format!("machine mount add -n sbx-a1 -v {data}:/opt/a:ro"));
    assert!(
        at("machine start") < add && add < at("machine exec"),
        "{calls:#?}"
    );
}

#[test]
fn a_start_fails_when_a_recorded_mount_cannot_be_added() {
    let (mut t, _) = env("stopped", &["DATA:/opt/a".into()]);
    t.runner().fail(
        &["machine", "mount", "add"],
        "NOT_FOUND",
        "mount source not found",
    );
    let err = t.sbt_err(&["start", "a1"]);
    assert!(
        err.contains("umount a1 ") && err.contains(":/opt/a"),
        "{err}"
    );
    assert!(t.calls().iter().any(|l| l.starts_with("machine stop")));
}

/// A sandbox that can write the folder's parent could swap it for a link to any host folder.
#[test]
fn a_start_refuses_a_recorded_mount_that_became_a_link() {
    let (mut t, data) = env("stopped", &["DATA:/opt/a".into()]);
    std::fs::remove_dir(&data).unwrap();
    std::fs::create_dir(t.ctx.cwd.join("private")).unwrap();
    std::os::unix::fs::symlink(t.ctx.cwd.join("private"), &data).unwrap();
    let err = t.sbt_err(&["start", "a1"]);
    assert!(
        err.contains("now leads to") && err.contains("bento umount"),
        "{err}"
    );
    // It can still be removed, by the path it was added with.
    t.sbt(&["umount", "a1", "data:/opt/a"]).unwrap();
    assert_eq!(
        changes(&t),
        ["machine update -n sbx-a1 --label sbx.mounts=[]"]
    );
}

#[test]
fn umount_removes_it_live_then_forgets_it() {
    let (mut t, _) = env("running", &["DATA:/opt/a:ro".into(), "DATA".into()]);
    t.sbt(&["umount", "a1", "data:/opt/a"]).unwrap();
    let got = changes(&t);
    assert_eq!(got[0], "machine mount remove -n sbx-a1 -t /opt/a");
    assert!(
        got[1].contains("sbx.mounts=[") && !got[1].contains("/opt/a"),
        "{got:?}"
    );
}

#[test]
fn umount_of_a_missing_folder_works_and_of_anything_else_is_refused() {
    let (mut t, data) = env("stopped", &["DATA".into()]);
    for spec in ["data:/opt/other", "/w/proj"] {
        let err = t.sbt_err(&["umount", "a1", spec]);
        assert!(err.contains("wasn't added to a1"), "{spec}: {err}");
    }
    assert!(changes(&t).is_empty());
    std::fs::remove_dir(&data).unwrap();
    t.sbt(&["umount", "a1", "data"]).unwrap();
    assert_eq!(
        changes(&t),
        ["machine update -n sbx-a1 --label sbx.mounts=[]"]
    );
}

#[test]
fn mount_refuses_bentos_own_files_and_a_clones_path() {
    let (mut t, data) = env("running", &[]);
    let config = t.ctx.paths.config.display().to_string();
    std::fs::create_dir_all(&config).unwrap();
    let err = t.sbt_err(&["mount", "a1", &format!("{config}:/opt/c:ro")]);
    assert!(err.contains("smolbento's own files"), "{err}");
    t.sandbox("a1", "running", &[("sbx.clone", &data)]);
    let err = t.sbt_err(&["mount", "a1", "data"]);
    assert!(err.contains("a1's clone"), "{err}");
    assert!(changes(&t).is_empty(), "{:?}", changes(&t));
}

/// Whatever `mount` accepted for a target, `umount` finds; without one it's the folder's own path.
#[test]
fn umount_takes_each_spelling_mount_does() {
    for spec in ["data:/opt/a:rw", "data:/opt/a/", "data:/opt//b/../a"] {
        let (mut t, _) = env("stopped", &["DATA:/opt/a".into()]);
        t.sbt(&["umount", "a1", spec]).unwrap();
        assert_eq!(changes(&t).len(), 1, "{spec}");
        t.sbt_err(&["umount", "a1", "data"]);
    }
}
