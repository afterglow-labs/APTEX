import assert from "node:assert/strict";
import test from "node:test";
import { taskDuration } from "./task-time.ts";

test("task duration starts on the first run and stops at completion or last activity", () => {
  const task = { status: "running", created_unix: 100, first_run_unix: 300 };
  assert.equal(taskDuration(task, 400), 100);
  assert.equal(taskDuration({ ...task, status: "done", completed_unix: 500 }, 900), 200);
  assert.equal(taskDuration({ ...task, status: "paused", last_activity_unix: 400 }, 900), 100);
});

test("older records use creation time and an inactive new task has zero duration", () => {
  const task = { status: "running", created_unix: 100 };
  assert.equal(taskDuration(task, 400), 300);
  assert.equal(taskDuration({ ...task, status: "created" }, 400), 0);
});
