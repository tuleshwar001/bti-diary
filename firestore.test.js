const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const STUDENT_UID = "student_101";
const TEACHER_UID = "teacher_202";
const ADMIN_UID = "admin_001";
const ADMIN_EMAIL = "tuleshwark30@gmail.com";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

function nowMinus(ms = 2000) {
  return new Date(Date.now() - ms);
}

test("Unauthenticated users cannot read or write any collection", async () => {
  const unauth = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauth.collection("users").where("campusId", "==", "BTI").get());
  await assertFails(unauth.collection("notices").where("campusId", "==", "BTI").get());
  await assertFails(unauth.collection("gallery_posts").where("campusId", "==", "BTI").get());
  await assertFails(unauth.collection("study_notes").where("campusId", "==", "BTI").get());
  await assertFails(unauth.collection("question_papers").where("campusId", "==", "BTI").get());
  await assertFails(unauth.collection("chat_messages").where("campusId", "==", "BTI").get());
});

test("Public profiles and private PII isolation work cleanly", async () => {
  const student = testEnv.authenticatedContext(STUDENT_UID, { email: "s@bti.edu", email_verified: true }).firestore();
  const teacher = testEnv.authenticatedContext(TEACHER_UID, { email: "t@bti.edu", email_verified: true }).firestore();
  const admin = testEnv.authenticatedContext(ADMIN_UID, { email: ADMIN_EMAIL, email_verified: true }).firestore();
  const ts = nowMinus();

  // Student creates own profile (no `id` field, no email field)
  await assertSucceeds(
    student.collection("users").doc(STUDENT_UID).set({
      campusId: "BTI",
      userId: STUDENT_UID,
      displayName: "Aarav Sharma",
      role: "STUDENT",
      department: "CSE",
      batch: "2026",
      bio: "Flutter & Kotlin enthusiast",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Reject ghost field / id field
  await assertFails(
    student.collection("users").doc("other_uid_bad").set({
      id: "other_uid_bad",
      campusId: "BTI",
      userId: "other_uid_bad",
      displayName: "Ghost",
      role: "STUDENT",
      department: "CSE",
      batch: "2026",
      bio: "",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Private PII doc
  await assertSucceeds(
    student.collection("users_private").doc(STUDENT_UID).set({
      userId: STUDENT_UID,
      email: "s@bti.edu",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Another non-admin cannot read student's private PII
  await assertFails(teacher.collection("users_private").doc(STUDENT_UID).get());
  // Bootstrapped verified admin can read
  await assertSucceeds(admin.collection("users_private").doc(STUDENT_UID).get());

  // Unverified spoofed admin email cannot read private PII
  const spoofAdmin = testEnv.authenticatedContext("spoof_999", { email: ADMIN_EMAIL, email_verified: false }).firestore();
  await assertFails(spoofAdmin.collection("users_private").doc(STUDENT_UID).get());

  // Student can update allowed profile fields but NOT role
  await assertSucceeds(
    student.collection("users").doc(STUDENT_UID).update({
      bio: "Updated bio",
      updatedAt: nowMinus(500),
    })
  );
  await assertFails(
    student.collection("users").doc(STUDENT_UID).update({
      role: "TEACHER",
      updatedAt: nowMinus(500),
    })
  );

  // Filtered query succeeds, unfiltered fails
  await assertSucceeds(teacher.collection("users").where("campusId", "==", "BTI").get());
  await assertFails(teacher.collection("users").get());
});

test("Multi-admin registry prevents self-escalation and enables admin delegation", async () => {
  const student = testEnv.authenticatedContext(STUDENT_UID, { email: "s@bti.edu", email_verified: true }).firestore();
  const spoof = testEnv.authenticatedContext("spoof_1", { email: ADMIN_EMAIL, email_verified: false }).firestore();
  const rootAdmin = testEnv.authenticatedContext(ADMIN_UID, { email: ADMIN_EMAIL, email_verified: true }).firestore();
  const ts = nowMinus();

  // Student cannot make self admin
  await assertFails(
    student.collection("admins").doc(STUDENT_UID).set({
      campusId: "BTI",
      userId: STUDENT_UID,
      grantedBy: STUDENT_UID,
      grantedByName: "Aarav",
      createdAt: ts,
    })
  );

  // Spoof unverified email cannot make self admin
  await assertFails(
    spoof.collection("admins").doc("spoof_1").set({
      campusId: "BTI",
      userId: "spoof_1",
      grantedBy: "spoof_1",
      grantedByName: "Spoof",
      createdAt: ts,
    })
  );

  // Verified bootstrapped admin registers self and promotes teacher
  await assertSucceeds(
    rootAdmin.collection("admins").doc(ADMIN_UID).set({
      campusId: "BTI",
      userId: ADMIN_UID,
      grantedBy: ADMIN_UID,
      grantedByName: "Campus Admin",
      createdAt: ts,
    })
  );
  await assertSucceeds(
    rootAdmin.collection("admins").doc(TEACHER_UID).set({
      campusId: "BTI",
      userId: TEACHER_UID,
      grantedBy: ADMIN_UID,
      grantedByName: "Campus Admin",
      createdAt: ts,
    })
  );

  // Cannot delete own admin record
  await assertFails(rootAdmin.collection("admins").doc(ADMIN_UID).delete());
  // Can revoke another admin
  await assertSucceeds(rootAdmin.collection("admins").doc(TEACHER_UID).delete());
});

test("Notices: student cannot pin; teacher and admin can pin", async () => {
  const student = testEnv.authenticatedContext(STUDENT_UID).firestore();
  const teacher = testEnv.authenticatedContext(TEACHER_UID).firestore();
  const ts = nowMinus();

  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("users").doc(TEACHER_UID).set({
      campusId: "BTI",
      userId: TEACHER_UID,
      displayName: "Prof. Rao",
      role: "TEACHER",
      department: "CSE",
      batch: "Faculty",
      bio: "",
      createdAt: ts,
      updatedAt: ts,
    });
  });

  // Student cannot create pinned notice
  await assertFails(
    student.collection("notices").doc("n_pin_fail").set({
      campusId: "BTI",
      authorId: STUDENT_UID,
      authorName: "Aarav",
      authorRole: "STUDENT",
      title: "Fake Urgent",
      body: "Testing pin gate",
      category: "URGENT",
      pinned: true,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Student creates unpinned notice
  await assertSucceeds(
    student.collection("notices").doc("n_ok").set({
      campusId: "BTI",
      authorId: STUDENT_UID,
      authorName: "Aarav",
      authorRole: "STUDENT",
      title: "Club Meetup",
      body: "Room 204 at 5 PM",
      category: "EVENT",
      pinned: false,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Student cannot pin later
  await assertFails(
    student.collection("notices").doc("n_ok").update({
      pinned: true,
      updatedAt: nowMinus(500),
    })
  );

  // Teacher can pin
  await assertSucceeds(
    teacher.collection("notices").doc("n_ok").update({
      pinned: true,
      updatedAt: nowMinus(400),
    })
  );

  // Filtered query succeeds
  await assertSucceeds(student.collection("notices").where("campusId", "==", "BTI").get());
  // Future timestamp rejected
  await assertFails(
    student.collection("notices").doc("n_future").set({
      campusId: "BTI",
      authorId: STUDENT_UID,
      authorName: "Aarav",
      authorRole: "STUDENT",
      title: "Future",
      body: "Clock skew test",
      category: "ANNOUNCEMENT",
      pinned: false,
      createdAt: new Date(Date.now() + 120000),
      updatedAt: new Date(Date.now() + 120000),
    })
  );
});

test("Gallery, Study Notes, Question Papers, and Chat flows work and block tampering", async () => {
  const student = testEnv.authenticatedContext(STUDENT_UID).firestore();
  const teacher = testEnv.authenticatedContext(TEACHER_UID).firestore();
  const ts = nowMinus();

  // Gallery create + react
  await assertSucceeds(
    student.collection("gallery_posts").doc("g1").set({
      campusId: "BTI",
      authorId: STUDENT_UID,
      authorName: "Aarav",
      authorRole: "STUDENT",
      caption: "Sunset over BTI Lawn",
      tag: "CAMPUS",
      imageData: "ZmFrZV9qcGVn",
      likedBy: [],
      fireBy: [],
      clapBy: [],
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertSucceeds(
    teacher.collection("gallery_posts").doc("g1").update({
      likedBy: [TEACHER_UID],
      updatedAt: nowMinus(500),
    })
  );
  await assertFails(
    teacher.collection("gallery_posts").doc("g1").update({
      caption: "Hijacked caption",
      updatedAt: nowMinus(400),
    })
  );

  // Study note create + download increment (+1 only)
  await assertSucceeds(
    teacher.collection("study_notes").doc("note1").set({
      campusId: "BTI",
      authorId: TEACHER_UID,
      authorName: "Prof. Rao",
      authorRole: "TEACHER",
      title: "Operating Systems Unit 3",
      subject: "Operating Systems",
      semester: "Sem 5",
      description: "Deadlocks & paging notes",
      fileName: "os_u3.pdf",
      fileMimeType: "application/pdf",
      fileSizeBytes: 24000,
      fileUrl: "https://example.edu/os_u3.pdf",
      downloadCount: 0,
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertSucceeds(
    student.collection("study_notes").doc("note1").update({
      downloadCount: 1,
      updatedAt: nowMinus(400),
    })
  );
  await assertFails(
    student.collection("study_notes").doc("note1").update({
      downloadCount: 99,
      updatedAt: nowMinus(300),
    })
  );

  // Question paper create + filtered query
  await assertSucceeds(
    teacher.collection("question_papers").doc("qp1").set({
      campusId: "BTI",
      authorId: TEACHER_UID,
      authorName: "Prof. Rao",
      authorRole: "TEACHER",
      title: "DBMS End Sem 2025",
      subject: "DBMS",
      semester: "Sem 4",
      year: "2025",
      examType: "END_SEM",
      fileName: "dbms_2025.pdf",
      fileMimeType: "application/pdf",
      fileSizeBytes: 18000,
      fileUrl: "https://example.edu/dbms_2025.pdf",
      downloadCount: 0,
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertSucceeds(student.collection("question_papers").where("campusId", "==", "BTI").get());

  // Chat message create + reaction
  await assertSucceeds(
    student.collection("chat_messages").doc("m1").set({
      campusId: "BTI",
      senderId: STUDENT_UID,
      senderName: "Aarav",
      senderRole: "STUDENT",
      text: "Welcome to BTI Diary! 🎉",
      heartBy: [],
      thumbsBy: [],
      laughBy: [],
      sparkBy: [],
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertSucceeds(
    teacher.collection("chat_messages").doc("m1").update({
      heartBy: [TEACHER_UID],
      updatedAt: nowMinus(200),
    })
  );
  await assertFails(
    teacher.collection("chat_messages").doc("m1").delete()
  );
});
