use crate::components::resource_form::{Draft, reset};
use crate::{AppState, api, resources::ResourceConfig, ui::*};
use glory::prelude::*;
use serde_json::Value;
pub fn page(app: AppState, config: ResourceConfig) -> Element {
    boxed(widget(move |scope| {
        let items = scope.cage(Vec::<Value>::new());
        let filter = scope.cage(String::new());
        let paged = matches!(config.slug, "users" | "syncers");
        let cursor = scope.cage(None::<String>);
        let more = scope.cage(None::<String>);
        let selected = scope.cage(None::<String>);
        let template = move || serde_json::from_str(config.template).expect("resource template");
        let editor = scope.cage(Draft::new(template()));
        let session = move || (app.api_base.get(), app.token.get(), app.account.get());
        let stamp = move || (session(), selected.get(), editor.get().revision);
        let index_generation = std::rc::Rc::new(std::cell::Cell::new(0u64));
        let busy = scope.cage(false);
        let message = scope.cage(String::new());
        let refresh = scope.cage(0_u64);
        let fresh_url = scope.cage(String::new());
        let clear_primary = scope.cage(false);
        let clear_secondary = scope.cage(false);
        let clear_content = scope.cage(false);
        let clear_metadata = scope.cage(false);
        let clear_headers = scope.cage(false);
        let network_status = scope.cage(String::new());
        let progress_busy = scope.cage(false);
        let progress_message = scope.cage(String::new());
        let owner = scope.clone();
        let mut previous = None;
        let mut last_query = String::new();
        let mut last_refresh = 0;
        let list_error = scope.cage(String::new());
        scope.effect(move || {
            let _ = refresh.get();
            let context = session();
            let q = if paged { filter.get() } else { String::new() };
            let after = cursor.get();
            let reset_page = previous.as_ref() != Some(&context)
                || last_query != q
                || last_refresh != refresh.get();
            last_query = q.clone();
            last_refresh = refresh.get();
            if previous.as_ref() != Some(&context) {
                previous = Some(context.clone());
                selected.set(None);
                editor.set(Draft::new(template()));
                items.set(vec![]);
                fresh_url.set(String::new());
                progress_message.set(String::new());
                network_status.set(String::new());
                clear_primary.set(false);
                clear_secondary.set(false);
                clear_content.set(false);
                clear_metadata.set(false);
                clear_headers.set(false);
            }
            let clock = index_generation.clone();
            let request = clock.get() + 1;
            clock.set(request);
            more.set(None);
            list_error.set(String::new());
            if reset_page {
                items.set(Vec::new());
                if after.is_some() {
                    cursor.set(None);
                    return;
                }
            }
            let _ = owner.spawn(async move {
                if paged {
                    if !q.is_empty() {
                        gloo_timers::future::TimeoutFuture::new(220).await;
                        if request != clock.get() {
                            return;
                        }
                    }
                    let mut path = config.endpoint.to_owned();
                    if !q.is_empty() {
                        path.push_str(&format!("?q={}", query_component(&q)));
                    }
                    if let Some(ref c) = after {
                        path.push(if q.is_empty() { '?' } else { '&' });
                        path.push_str(&format!("cursor={}", query_component(c)));
                    }
                    let result = app.request("GET", &path, None).await.and_then(api::page);
                    if request != clock.get()
                        || session() != context
                        || filter.get() != q
                        || cursor.get() != after
                    {
                        return;
                    }
                    match result {
                        Ok(page) => {
                            if after.is_some() && page.next_cursor == after {
                                list_error.set("Repeated list cursor".into());
                                return;
                            }
                            let mut rows = if after.is_some() {
                                items.get()
                            } else {
                                Vec::new()
                            };
                            rows.extend(page.items);
                            items.set(rows);
                            more.set(page.next_cursor);
                        }
                        Err(e) => list_error.set(e),
                    }
                    return;
                }
                let mut rows = Vec::new();
                let mut page = 1;
                loop {
                    let path = if page == 1 {
                        config.endpoint.to_owned()
                    } else {
                        format!("{}?page={page}", config.endpoint)
                    };
                    let result = app
                        .request("GET", &path, None)
                        .await
                        .and_then(api::collection);
                    if request != clock.get() || session() != context {
                        return;
                    }
                    match result {
                        Err(e) => {
                            list_error.set(e);
                            return;
                        }
                        Ok((batch, total)) => {
                            if batch.is_empty() && total.is_some_and(|n| n > rows.len() as u64)
                                || page > 1
                                    && batch.first().and_then(api::item_id)
                                        == rows.first().and_then(api::item_id)
                            {
                                list_error.set("Server returned an inconsistent page".into());
                                return;
                            }
                            rows.extend(batch);
                            if total.is_none_or(|n| rows.len() as u64 >= n) {
                                break;
                            }
                            page += 1;
                        }
                    }
                }
                list_error.set(String::new());
                items.set(rows);
            });
        });
        let visible = scope.bond(move || {
            if paged {
                return items.get();
            }
            let needle = filter.get().to_lowercase();
            items
                .get()
                .into_iter()
                .filter(|v| api::filter_matches(v, &needle))
                .collect::<Vec<_>>()
        });
        let list = each(visible)
            .key(|v| api::item_id(v).unwrap_or_else(|| v.to_string()))
            .children(move |row| {
                widget(move |scope| {
                    let value = row.value;
                    let button = sapid::button()
                        .label(scope.bond(move || api::item_title(&value.get())))
                        .on_press(move || {
                            let data = value.get();
                            selected.set(api::item_id(&data));
                            reset(editor, data);
                            message.set(String::new());
                            fresh_url.set(String::new());
                            clear_primary.set(false);
                            clear_secondary.set(false);
                            clear_content.set(false);
                            clear_metadata.set(false);
                            clear_headers.set(false);
                            network_status.set(String::new());
                            progress_message.set(String::new());
                        });
                    stack((
                        button,
                        text().content_fn(move || api::item_subtitle(&value.get())),
                    ))
                    .build(scope)
                })
            });
        stack((
            heading(config.label),
            label(config.description),
            field(scope, "Filter resources", filter),
            stack((notice(list_error),list,
                text().content_fn(move ||if list_error.get().is_empty()&&visible.get().is_empty(){"No matching resources".to_owned()}else{String::new()}),
                when(scope.bond(move ||more.get().is_some()),move ||sapid::button().label("Load more").on_press(move ||cursor.set(more.get()))),
            )),
            sapid::button().label("New resource").on_press(move || {
                selected.set(None);
                reset(editor,template());fresh_url.set(String::new());progress_message.set(String::new());
                clear_primary.set(false); clear_secondary.set(false); clear_content.set(false); clear_metadata.set(false);clear_headers.set(false);network_status.set(String::new());
            }),
            crate::components::resource_form::form(config, editor, message),
            stack((
            when(scope.bond(move || config.slug == "providers" && selected.get().is_some()), move || widget(move |scope| {
                stack((
                    label("Credential removal applies only when Save resource succeeds. Type a replacement in the relevant field to rotate a credential."),
                    sapid::checkbox().label("Clear saved client secret").checked(clear_primary).on_checked_change(move |value| clear_primary.set(value)),
                    when(scope.bond(move || editor.get().payload().ok().is_some_and(|v|v["category"]!="Email")), move || widget(move |scope| {
                        sapid::checkbox().label("Clear saved secondary client secret").checked(clear_secondary).on_checked_change(move |value| clear_secondary.set(value)).build(scope)
                    })),
                    when(scope.bond(move || editor.get().payload().ok().is_some_and(|v|v["type"]=="WeChat")), move || widget(move |scope| {
                        sapid::checkbox().label("Clear saved WeChat private key").checked(clear_content).on_checked_change(move |value| clear_content.set(value)).build(scope)
                    })),
                    sapid::checkbox().label("Clear all saved metadata").checked(clear_metadata).on_checked_change(move |value| clear_metadata.set(value)),
                    sapid::checkbox().label("Clear all saved HTTP headers").checked(clear_headers).on_checked_change(move |value| clear_headers.set(value)),
                )).build(scope)
            })),
            when(scope.bond(move || matches!(config.slug,"providers"|"syncers") && selected.get().is_some()
                && app.account.get().is_some_and(|account|account.owner=="built-in" && account.is_admin)
                && editor.get().value["supports_network_approval"]==true), move ||widget(move |scope|{
                let directory=config.slug=="syncers";
                let kind=if directory{"directory"}else{"provider"};
                let operation=move |method:&'static str|async move{
                    let start=stamp();
                    let id=selected.get().ok_or("Select a saved record first.")?;
                    let body=(method=="POST").then(||serde_json::json!({"allow_private":true}));
                    let result=app.request(method,&format!("{}/{}/network-approval",config.endpoint,query_component(&id)),body).await;
                    if stamp()!=start{return Ok(String::new());}
                    let value=result?;
                    let targets=value["target_origins"].as_array().map(|values|format!(" Targets: {}",values.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))).unwrap_or_default();
                    let status=if method=="POST" || value["allow_private"]==true{format!("Private {kind} endpoints are approved for the saved configuration.")}
                        else if value["stale"]==true{format!("The saved {kind} configuration changed. Review its endpoints before approving again.")}
                        else{format!("Private {kind} endpoints are not approved for the saved configuration.")};
                    network_status.set(status+&targets);
                    Ok(match method{
                        "POST"=>format!("Private {kind} endpoints approved."),
                        "DELETE" if directory=>"Private directory network approval revoked.".into(),
                        "DELETE"=>"Private provider endpoint approval revoked.".into(),
                        _=>String::new()
                    })
                };
                stack((
                    label("Review the saved endpoints and credentials before allowing private network access. Review again after changing the configuration."),
                    action(scope,if directory{"Load directory network approval"}else{"Load private provider approval"},busy,message,move ||operation("GET")),
                    action(scope,&format!("Approve private {kind} endpoints"),busy,message,move ||operation("POST")),
                    action(scope,if directory{"Revoke directory network approval"}else{"Revoke private provider approval"},busy,message,move ||operation("DELETE")),
                    notice(network_status),
                )).build(scope)
            })),
            )),
            when(scope.bond(move || !matches!(config.slug,"payments"|"orders"|"records")),move || widget(move |scope| stack((
            action(scope, "Save resource", busy, message, move || async move {
                let mut value=editor.get().payload()?;
                let start=stamp();
                let id=selected.get();
                if config.slug == "providers" && id.is_some() {
                    for (field, clear, protected) in [
                        ("client_secret", clear_primary.get(), true),
                        ("client_secret2", clear_secondary.get(), value["category"] != "Email"),
                        ("content", clear_content.get(), value["type"] == "WeChat"),
                    ] {
                        if protected {
                            if clear { value[field] = serde_json::json!(""); }
                            else if value[field].as_str().is_none_or(|s|s.is_empty() || s=="***") {
                                value.as_object_mut().unwrap().remove(field);
                            }
                        }
                    }
                    if clear_headers.get() { value["http_headers"] = serde_json::json!(""); }
                    if clear_metadata.get() { value["metadata"] = serde_json::json!(""); }
                    else if value["metadata"].as_str().is_some_and(|s|s.is_empty()) { value.as_object_mut().unwrap().remove("metadata"); }
                }
                crate::components::resource_form::retain_writable(config.slug,id.is_none(),&mut value)?;
                let path = id
                    .as_ref()
                    .map(|id| format!("{}/{}", config.endpoint, query_component(id)))
                    .unwrap_or_else(|| config.endpoint.into());
                let saved = app.request(
                    if id.is_some() { "PUT" } else { "POST" },
                    &path,
                    Some(value),
                )
                .await;
                if stamp()!=start {return Ok(String::new());}
                let saved=saved?;
                let mut cleaned=if saved.get("id").is_some(){saved}else{saved["data"].clone()};
                let saved_id=api::item_id(&cleaned).ok_or("Missing saved resource id")?;
                if id.as_ref().is_some_and(|id|id!=&saved_id){return Err("Unexpected saved resource id".into());}
                for key in ["password","password_hash","private_key","kerberos_keytab","client_secret","client_secret2","content"]{
                    if key=="client_secret2" && cleaned["category"]=="Email" || key=="content" && cleaned["type"]!="WeChat"{continue;}
                    if cleaned[key].as_str().is_some_and(|v|!v.is_empty()){cleaned[key]=Value::String("***".into());}
                }
                selected.set(Some(saved_id));
                reset(editor,cleaned);
                clear_primary.set(false);clear_secondary.set(false);clear_content.set(false);clear_metadata.set(false);clear_headers.set(false);
                network_status.set(String::new());fresh_url.set(String::new());progress_message.set(String::new());
                refresh.set(refresh.get() + 1);
                Ok("Resource saved.".into())
            }),
            action(
                scope,
                "Delete selected resource",
                busy,
                message,
                move || async move {
                    let start=stamp();
                    let id=selected.get().ok_or("Select a resource first")?;
                    let deletion=app.request(
                        "DELETE",
                        &format!("{}/{}", config.endpoint, query_component(&id)),
                        None,
                    )
                    .await;
                    if stamp()!=start{return Ok(String::new());}
                    deletion?;
                    selected.set(None);
                    reset(editor,template());fresh_url.set(String::new());progress_message.set(String::new());network_status.set(String::new());
                    refresh.set(refresh.get() + 1);
                    Ok("Resource deleted.".into())
                },
            ),
            )).build(scope))),
            when(scope.bond(move || config.slug == "syncers"), move || {
                widget(move |scope| {
                    stack((action(
                        scope,
                        "Run selected syncer",
                        busy,
                        message,
                        move || async move {
                            let start=stamp();
                            let id=selected.get().ok_or("Select a syncer first.")?;
                            let result = app
                                .request(
                                    "POST",
                                    &format!("/api/syncers/{}/run", query_component(&id)),
                                    None,
                                )
                                .await;
                            if stamp()!=start{return Ok(String::new());}
                            let result=result?;
                            refresh.set(refresh.get() + 1);
                            if result["status"] != "ok" {
                                return Err(result["msg"].as_str().unwrap_or("Synchronization failed; review source settings and progress.").to_string());
                            }
                            Ok(format!(
                                "Synchronization completed. Updated: {}. Disabled: {}.",
                                result["recordsSynced"].as_u64().unwrap_or(0),
                                result["recordsForbidden"].as_u64().unwrap_or(0)
                            ))
                        },
                    ), action(scope, "Refresh synchronization progress", progress_busy, progress_message, move || async move {
                        let start=stamp();
                        let id=selected.get().ok_or("Select a saved syncer first.")?;
                        let api_base = app.api_base.get();
                        let result = app.request("GET", &format!("/api/syncers/{}/progress", query_component(&id)), None).await;
                        if stamp()!=start{return Ok(String::new());}
                        let result=result?;
                        if selected.get().as_deref() != Some(id.as_str()) || app.api_base.get() != api_base {
                            return Ok(String::new());
                        }
                        if result.is_null() { return Ok("No cloud synchronization has started for this source.".into()); }
                        Ok(format!("Synchronization {}. Phase: {}. Pages: {}. Bytes: {}. Resumes: {}.{}",
                            result["status"].as_str().unwrap_or("unknown"), result["phase"].as_str().unwrap_or("unknown"),
                            result["pages"].as_i64().unwrap_or(0), result["bytes"].as_i64().unwrap_or(0), result["resumes"].as_i64().unwrap_or(0),
                            result["error"].as_str().map(|error| format!(" {error}")).unwrap_or_default()))
                    }), notice(progress_message))).build(scope)
                })
            }),
            when(scope.bond(move || config.slug == "resources"), move || {
                widget(move |scope| {
                    stack((
                        action(
                            scope,
                            "Get fresh resource URL",
                            busy,
                            message,
                            move || async move {
                                let start=stamp();
                                let id=selected.get().ok_or("Select a resource first.")?;
                                let value = app
                                    .request(
                                        "GET",
                                        &format!("/api/resource-url/{}", query_component(&id)),
                                        None,
                                    )
                                    .await;
                                if stamp()!=start{return Ok(String::new());}
                                let value=value?;
                                fresh_url.set(
                                    value["url"]
                                        .as_str()
                                        .ok_or("Resource URL missing")?
                                        .to_string(),
                                );
                                Ok(format!(
                                    "Resource access: {}. Expiry: {}.",
                                    value["access"].as_str().unwrap_or("unknown"),
                                    value["expires_at"]
                                        .as_str()
                                        .unwrap_or("public or authenticated proxy")
                                ))
                            },
                        ),
                        text().content_fn(move || fresh_url.get()),
                        action(
                            scope,
                            "Download selected resource",
                            busy,
                            message,
                            move || async move {
                                let start=stamp();
                                let id=selected.get().ok_or("Select a resource first.")?;
                                let value: Value = editor.get().payload()
                                    .map_err(|_| "Select a valid resource")?;
                                let download=api::download_resource(
                                    &api::build_url(
                                        &app.api_base.get(),
                                        &format!("/api/download-resource/{}", query_component(&id)),
                                    ),
                                    app.token.get().as_deref(),
                                    value["file_name"]
                                        .as_str()
                                        .or_else(|| value["name"].as_str())
                                        .unwrap_or("download"),
                                )
                                .await;
                                if stamp()!=start{return Ok(String::new());}
                                download?;
                                Ok("Resource download started.".into())
                            },
                        ),
                    ))
                    .build(scope)
                })
            }),
            notice(message),
        ))
        .build(scope)
    }))
}
