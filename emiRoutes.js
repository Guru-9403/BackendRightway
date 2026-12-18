/**
 * EMI Institute Module Routes (Additive Express Module for Rightway Skill Builder)
 *
 * Provides Courses, EMI Schedules, Enrollments, Payments, Receipts,
 * Notifications, Institute Info, and EMI Admin endpoints using existing
 * Prisma + Supabase PostgreSQL and Rightway JWT auth/role middlewares.
 */

const crypto = require("crypto");
const { z } = require("zod");

// Splits a course fee into monthly EMIs using integer paise to avoid rounding drift.
function buildSchedule(totalFee, months, start) {
  const totalPaise = Math.round(Number(totalFee) * 100);
  const base = Math.floor(totalPaise / months);
  const schedule = [];
  let allocated = 0;

  for (let i = 0; i < months; i++) {
    const paise = i === months - 1 ? totalPaise - allocated : base;
    allocated += paise;
    const due = new Date(start);
    due.setMonth(due.getMonth() + i);
    schedule.push({ sequence: i + 1, amount: paise / 100, dueDate: due });
  }
  return schedule;
}

const createCourseSchema = z.object({
  name: z.string().trim().min(2, "Course name is required."),
  description: z.string().trim().optional().nullable(),
  category: z.enum(["COURSE", "IT_SOLUTION"]).optional().default("COURSE"),
  totalFee: z.coerce.number().positive("Total fee must be greater than 0."),
  durationMonths: z.coerce.number().int().min(1, "Duration must be at least 1 month."),
  emiMonths: z.coerce.number().int().min(1, "EMI months must be at least 1."),
});

const updateCourseSchema = createCourseSchema.partial().extend({
  active: z.boolean().optional(),
});

const enrollSchema = z.object({
  courseId: z.string().min(1, "courseId is required."),
  paymentMode: z.enum(["MANUAL", "AUTOPAY"]).default("MANUAL"),
  studyMode: z.enum(["ONLINE", "OFFLINE"]).default("ONLINE"),
});

const attendanceMarkSchema = z.object({
  date: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "Date must be YYYY-MM-DD.")
    .optional(),
  studyMode: z.enum(["ONLINE", "OFFLINE"]).default("OFFLINE"),
  note: z.string().trim().max(200).optional().nullable(),
  action: z.enum(["mark", "toggle"]).default("toggle"),
});

const progressSchema = z.object({
  progressPercent: z.coerce.number().int().min(0).max(100),
  projectsDone: z.coerce.number().int().min(0),
});

const updateProfileSchema = z.object({
  name: z.string().trim().min(2).optional(),
  phone: z.string().trim().max(30).optional().nullable(),
  address: z.string().trim().max(300).optional().nullable(),
});

const instituteSchema = z.object({
  name: z.string().trim().min(2, "Institute name is required."),
  description: z.string().trim().optional().nullable(),
  history: z.string().trim().optional().nullable(),
});

function registerEmiRoutes({ app, prisma, requireAuth, requireAdmin, recordAuditLog }) {
  async function withDbRetry(fn, retries = 2) {
    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        return await fn();
      } catch (err) {
        const msg = String(err?.message || "");
        const isTransient = err?.code === "P1001" || err?.code === "P1017" || err?.code === "P2024" || msg.includes("Can't reach database server");
        if (!isTransient || attempt === retries) throw err;
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
      }
    }
  }

  const RIGHTWAY_COURSE_CATALOG = [
    {
      websiteId: "ui_ux_design",
      name: "UI/UX design",
      categoryLabel: "Product Design",
      durationLabel: "6 Weeks",
      level: "All Levels",
      description: "Master wireframing, modern typography, Figma design systems, user flows, and interactive app prototyping.",
      topics: ["UI Components & Layouts", "Figma Design Systems", "User Research & Wireframes", "Interactive Prototyping"],
      tools: "Figma, FigJam, Adobe XD",
      levelsCount: 15,
      totalFee: 15000,
      durationMonths: 2,
      emiMonths: 2,
      category: "COURSE",
    },
    {
      websiteId: "ui_ux_architect",
      name: "UI/UX Architect",
      categoryLabel: "System Design",
      durationLabel: "8 Weeks",
      level: "Intermediate / Advanced",
      description: "Information architecture, design tokens, responsive layout frameworks, micro-interactions, and accessibility standards.",
      topics: ["Information Architecture", "Enterprise Design Tokens", "Design System Governance", "Usability Testing & Metrics"],
      tools: "Figma, Storybook, Miro",
      levelsCount: 15,
      totalFee: 18000,
      durationMonths: 2,
      emiMonths: 2,
      category: "COURSE",
    },
    {
      websiteId: "graphic_design",
      name: "Graphic design",
      categoryLabel: "Creative Media",
      durationLabel: "8 Weeks",
      level: "12 Interactive Levels",
      description: "Full hands-on curriculum with video lessons covering Photoshop, Illustrator, CorelDRAW, typography, poster design, and brand identity.",
      topics: ["Vector Pen Tool & Logos", "Photoshop Retouching", "Color Harmony & Layout", "Print & Prepress Media"],
      tools: "Photoshop, Illustrator, CorelDRAW",
      levelsCount: 12,
      totalFee: 15000,
      durationMonths: 2,
      emiMonths: 2,
      category: "COURSE",
    },
    {
      websiteId: "industrial_design",
      name: "Industrial design",
      categoryLabel: "Product & 3D",
      durationLabel: "10 Weeks",
      level: "Beginner to Advanced",
      description: "Product sketching, conceptual 3D rendering, materials, ergonomic packaging, and manufacturing-ready specifications.",
      topics: ["Product Conceptualization", "Rapid Ideation Sketching", "3D Modeling Basics", "Packaging & Material Specs"],
      tools: "SolidWorks / Blender, AutoCAD",
      levelsCount: 15,
      totalFee: 20000,
      durationMonths: 3,
      emiMonths: 3,
      category: "COURSE",
    },
    {
      websiteId: "python",
      name: "Python",
      categoryLabel: "Programming",
      durationLabel: "6 Weeks",
      level: "Beginner Friendly",
      description: "Core Python from variables, data types, and loops to functions, object-oriented design, file processing, and automation scripts.",
      topics: ["Python Fundamentals & Syntax", "Lists, Dictionaries & Tuples", "Functions & OOP Concepts", "Automation & Scripting"],
      tools: "Python 3, VS Code, Jupyter",
      levelsCount: 15,
      totalFee: 12000,
      durationMonths: 2,
      emiMonths: 2,
      category: "COURSE",
    },
    {
      websiteId: "machine_learn",
      name: "Machine learn",
      categoryLabel: "Artificial Intelligence",
      durationLabel: "10 Weeks",
      level: "Intermediate",
      description: "Foundations of supervised & unsupervised learning, regression algorithms, classification, decision trees, and model metrics.",
      topics: ["Data Preprocessing & EDA", "Supervised Learning Models", "Unsupervised Clustering", "Model Evaluation & Tuning"],
      tools: "Scikit-Learn, Pandas, Matplotlib",
      levelsCount: 15,
      totalFee: 18000,
      durationMonths: 3,
      emiMonths: 3,
      category: "COURSE",
    },
    {
      websiteId: "python_ml",
      name: "Python & ML",
      categoryLabel: "Data Science & AI",
      durationLabel: "12 Weeks",
      level: "Comprehensive",
      description: "Complete Python data science track integrating NumPy, Pandas, Scikit-learn, deep learning basics, and real-world predictive modeling.",
      topics: ["NumPy & Pandas Analytics", "Machine Learning Pipelines", "Neural Networks Intro", "End-to-End Capstone Project"],
      tools: "Python, TensorFlow, Scikit-learn",
      levelsCount: 15,
      totalFee: 22000,
      durationMonths: 3,
      emiMonths: 3,
      category: "COURSE",
    },
    {
      websiteId: "medical_coding",
      name: "Medical coding",
      categoryLabel: "Healthcare Informatics",
      durationLabel: "8 Weeks",
      level: "15 Clinical Levels",
      description: "Comprehensive clinical coding certification with live chart simulator covering ICD-10-CM, CPT-4, HCPCS Level II, and CMS-1500 billing.",
      topics: ["Medical Terminology & Anatomy", "ICD-10-CM Diagnosis Coding", "CPT Procedure Coding", "HCPCS & Clean Claim Billing"],
      tools: "ICD-10 Manual, CPT Coding, CMS-1500",
      levelsCount: 15,
      totalFee: 15000,
      durationMonths: 2,
      emiMonths: 2,
      category: "COURSE",
    },
    {
      websiteId: "office_accounting",
      name: "Office Accounting",
      categoryLabel: "Finance & Accounts",
      durationLabel: "6 Weeks",
      level: "Practical Office",
      description: "Real-world office accounting: journal entries, cash books, double entry system, ledger posting, trial balance, and financial reports.",
      topics: ["Accounting Golden Rules", "Ledger Accounts & Postings", "Bank Reconciliation (BRS)", "Final Accounts & Reports"],
      tools: "Accounting Registers, Excel, Tally",
      levelsCount: 15,
      totalFee: 10000,
      durationMonths: 2,
      emiMonths: 2,
      category: "COURSE",
    },
    {
      websiteId: "tally",
      name: "Tally",
      categoryLabel: "Business Software",
      durationLabel: "6 Weeks",
      level: "Industry Certified",
      description: "Master Tally Prime: company creation, GST invoices, inventory management, purchase/sales orders, TDS, and final balance sheets.",
      topics: ["Tally Prime Navigation", "GST Invoicing & Taxation", "Inventory & Stock Tracking", "Balance Sheet & Profit/Loss"],
      tools: "Tally Prime, GST Portal",
      levelsCount: 15,
      totalFee: 10000,
      durationMonths: 2,
      emiMonths: 2,
      category: "COURSE",
    },
    {
      websiteId: "excel",
      name: "Excel",
      categoryLabel: "Business Productivity",
      durationLabel: "4 Weeks",
      level: "Basic to Advanced",
      description: "From basic spreadsheets to advanced formulas (XLOOKUP, INDEX/MATCH), Pivot Tables, dynamic charts, data validation, and automation.",
      topics: ["Formulas & Functions Mastery", "Pivot Tables & Slicers", "Lookup Functions (XLOOKUP)", "Interactive Dashboard Creation"],
      tools: "Microsoft Excel, Google Sheets",
      levelsCount: 15,
      totalFee: 8000,
      durationMonths: 1,
      emiMonths: 1,
      category: "COURSE",
    },
    {
      websiteId: "adobe_illustrator",
      name: "Adobe illustrator",
      categoryLabel: "Graphic Design Suite",
      durationLabel: "4 Weeks",
      level: "Interactive Studio",
      description: "Vector graphics mastery: Pen Tool precision, logo design, typography styling, custom brand vectors, and SVG preparation.",
      topics: ["Pen Tool & Bezier Paths", "Shape Builder & Pathfinder", "Logo & Icon Design", "Color Palettes & Export"],
      tools: "Adobe Illustrator 2024",
      levelsCount: 15,
      totalFee: 9000,
      durationMonths: 1,
      emiMonths: 1,
      category: "COURSE",
    },
    {
      websiteId: "adobe_photoshop",
      name: "Adobe Photoshop",
      categoryLabel: "Graphic Design Suite",
      durationLabel: "4 Weeks",
      level: "Interactive Studio",
      description: "Professional photo retouching, layer masks, non-destructive editing, color grading, adjustments, and digital composites.",
      topics: ["Layer Masks & Selections", "Skin Retouching & Healing", "Curves & Color Adjustment", "Poster Composite Design"],
      tools: "Adobe Photoshop 2024",
      levelsCount: 15,
      totalFee: 9000,
      durationMonths: 1,
      emiMonths: 1,
      category: "COURSE",
    },
    {
      websiteId: "coreldraw",
      name: "Coreldraw",
      categoryLabel: "Graphic Design Suite",
      durationLabel: "4 Weeks",
      level: "Interactive Studio",
      description: "Vector design for advertising and print media: flex banners, business cards, brochures, flyers, and prepress output.",
      topics: ["Vector Layouts & Page Setup", "Artistic Media & Contour", "Brochure & Flex Banner Design", "Color Separation for Print"],
      tools: "CorelDRAW Technical Suite",
      levelsCount: 15,
      totalFee: 9000,
      durationMonths: 1,
      emiMonths: 1,
      category: "COURSE",
    },
  ];

  const WEBSITE_COURSE_INDEX = new Map(
    RIGHTWAY_COURSE_CATALOG.map((spec, index) => [spec.name.trim().toLowerCase(), { spec, index }])
  );

  function enrichCourseWithWebsiteDetails(course) {
    if (!course) return course;
    const hit = WEBSITE_COURSE_INDEX.get(String(course.name || "").trim().toLowerCase());
    if (!hit) {
      const months = Number(course.durationMonths || 1);
      return {
        ...course,
        courseCategory: course.category === "IT_SOLUTION" ? "IT Solution" : "Rightway Course",
        durationLabel: `${months} ${months === 1 ? "Month" : "Months"}`,
        level: "All Levels",
        topics: [],
        tools: "",
        levelsCount: 15,
        isWebsiteCourse: false,
      };
    }
    const { spec } = hit;
    return {
      ...course,
      name: spec.name,
      description: course.description || spec.description,
      websiteId: spec.websiteId,
      courseCategory: spec.categoryLabel,
      durationLabel: spec.durationLabel,
      level: spec.level,
      topics: spec.topics,
      tools: spec.tools,
      levelsCount: spec.levelsCount,
      isWebsiteCourse: true,
    };
  }

  async function syncRightwayCatalog() {
    // Normalize generic starter names only if they have no enrollments
    const legacyRenames = [
      ["Graphic Designer", "Graphic design"],
      ["Medical Coding", "Medical coding"],
    ];
    for (const [oldName, newName] of legacyRenames) {
      const oldCourse = await prisma.emiCourse.findFirst({
        where: { name: oldName },
        include: { _count: { select: { enrollments: true } } },
      });
      const alreadyNew = await prisma.emiCourse.findFirst({ where: { name: newName } });
      if (oldCourse && !alreadyNew && oldCourse._count.enrollments === 0) {
        const spec = RIGHTWAY_COURSE_CATALOG.find((c) => c.name === newName);
        await prisma.emiCourse.update({
          where: { id: oldCourse.id },
          data: {
            name: newName,
            ...(spec ? { description: spec.description } : {}),
          },
        });
      }
    }

    // Deactivate legacy Fullstack Course seed only if unused (keep all custom admin-added courses active)
    const legacyFullstack = await prisma.emiCourse.findFirst({
      where: { name: "Fullstack Course", active: true },
      include: { _count: { select: { enrollments: true } } },
    });
    if (legacyFullstack && legacyFullstack._count.enrollments === 0) {
      await prisma.emiCourse.update({
        where: { id: legacyFullstack.id },
        data: { active: false },
      });
    }

    const existing = await prisma.emiCourse.findMany({ select: { id: true, name: true, description: true } });
    const existingSet = new Set(existing.map((c) => c.name.trim().toLowerCase()));
    const missing = RIGHTWAY_COURSE_CATALOG
      .filter((c) => !existingSet.has(c.name.trim().toLowerCase()))
      .map((c) => ({
        name: c.name,
        description: c.description,
        category: c.category,
        totalFee: c.totalFee,
        durationMonths: c.durationMonths,
        emiMonths: c.emiMonths,
      }));
    if (missing.length > 0) {
      await prisma.emiCourse.createMany({ data: missing });
    }
    return { added: missing.length, totalCatalog: RIGHTWAY_COURSE_CATALOG.length };
  }

  let seededOk = false;
  async function ensureEmiDefaults() {
    if (seededOk) return;
    try {
      await withDbRetry(() =>
        prisma.instituteInfo.upsert({
          where: { id: 1 },
          update: {},
          create: {
            id: 1,
            name: "Rightway Institute",
            description: "Skill-development courses and IT solutions.",
            history: "Empowering students with practical training and flexible EMI plans.",
          },
        })
      );

      await withDbRetry(() => syncRightwayCatalog());
      seededOk = true;
    } catch (err) {
      console.warn("[EMI Module] Seed check skipped:", err.message);
    }
  }

  // Mark overdue installments automatically (non-blocking, delayed so startup pool stays free)
  async function refreshOverdueInstallments() {
    try {
      await prisma.emiInstallment.updateMany({
        where: { status: "PENDING", dueDate: { lt: new Date() } },
        data: { status: "OVERDUE" },
      });
    } catch (err) {
      console.warn("[EMI Module] Overdue refresh warning:", err.message);
    }
  }

  setTimeout(() => {
    ensureEmiDefaults().then(refreshOverdueInstallments);
  }, 15000).unref();
  setInterval(refreshOverdueInstallments, 6 * 60 * 60 * 1000).unref();

  /* =========================================================
     STUDENT PROFILE & INSTITUTE INFO
     ========================================================= */

  app.patch(["/api/me", "/api/auth/me"], requireAuth, async (req, res) => {
    try {
      const parsed = updateProfileSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ message: parsed.error.errors[0]?.message || "Invalid profile data." });
      }
      const data = {};
      if (parsed.data.name !== undefined) data.name = parsed.data.name;
      if (parsed.data.phone !== undefined) data.phone = parsed.data.phone || null;
      if (parsed.data.address !== undefined) data.address = parsed.data.address || null;

      const updated = await prisma.user.update({
        where: { id: req.user._id },
        data,
        select: {
          id: true,
          name: true,
          email: true,
          phone: true,
          address: true,
          role: true,
          studentId: true,
          enrolledCourse: true,
          createdAt: true,
        },
      });
      res.json({ ...updated, _id: updated.id });
    } catch (err) {
      console.error("[EMI] PATCH /api/me error:", err);
      res.status(500).json({ message: "Failed to update profile." });
    }
  });

  app.get(["/api/institute", "/api/emi/institute"], async (req, res) => {
    try {
      const info = await prisma.instituteInfo.findUnique({ where: { id: 1 } });
      res.json(
        info || {
          id: 1,
          name: "Rightway Institute",
          description: "Skill-development courses and IT solutions.",
          history: "Empowering students with practical training and flexible EMI plans.",
        }
      );
    } catch (err) {
      res.status(500).json({ message: "Failed to load institute details." });
    }
  });

  app.put("/api/emi/institute", requireAuth, requireAdmin, async (req, res) => {
    try {
      const parsed = instituteSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ message: parsed.error.errors[0]?.message || "Invalid institute details." });
      }
      const saved = await prisma.instituteInfo.upsert({
        where: { id: 1 },
        update: {
          name: parsed.data.name,
          description: parsed.data.description ?? null,
          history: parsed.data.history ?? null,
        },
        create: {
          id: 1,
          name: parsed.data.name,
          description: parsed.data.description ?? null,
          history: parsed.data.history ?? null,
        },
      });
      res.json(saved);
    } catch (err) {
      res.status(500).json({ message: "Failed to save institute details." });
    }
  });

  /* =========================================================
     EMI COURSES
     ========================================================= */

  app.get("/api/courses", requireAuth, async (req, res) => {
    try {
      await ensureEmiDefaults();
      const courses = await prisma.emiCourse.findMany({
        where: { active: true },
        orderBy: { createdAt: "desc" },
      });
      const enriched = courses
        .map(enrichCourseWithWebsiteDetails)
        .sort((a, b) => {
          // Show newly added custom admin courses first (newest first), then website catalog in order
          if (!a.isWebsiteCourse && b.isWebsiteCourse) return -1;
          if (a.isWebsiteCourse && !b.isWebsiteCourse) return 1;
          if (!a.isWebsiteCourse && !b.isWebsiteCourse) {
            return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
          }
          const idxA = WEBSITE_COURSE_INDEX.get(a.name.trim().toLowerCase())?.index ?? 999;
          const idxB = WEBSITE_COURSE_INDEX.get(b.name.trim().toLowerCase())?.index ?? 999;
          return idxA - idxB;
        });
      res.json(enriched);
    } catch (err) {
      res.status(500).json({ message: "Failed to fetch courses." });
    }
  });

  app.get("/api/emi/courses", requireAuth, async (req, res) => {
    try {
      const courses = await prisma.emiCourse.findMany({
        where: { active: true },
        orderBy: { createdAt: "desc" },
      });
      res.json(courses.map(enrichCourseWithWebsiteDetails));
    } catch (err) {
      res.status(500).json({ message: "Failed to fetch courses." });
    }
  });

  app.get(["/api/courses/:id", "/api/emi/courses/:id"], requireAuth, async (req, res) => {
    try {
      const course = await prisma.emiCourse.findUnique({ where: { id: req.params.id } });
      if (!course) return res.status(404).json({ message: "Course not found." });
      res.json(enrichCourseWithWebsiteDetails(course));
    } catch (err) {
      res.status(500).json({ message: "Failed to fetch course." });
    }
  });

  app.post(["/api/courses", "/api/emi/courses"], requireAuth, requireAdmin, async (req, res) => {
    try {
      const parsed = createCourseSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ message: parsed.error.errors[0]?.message || "Invalid course data." });
      }
      const created = await prisma.emiCourse.create({
        data: {
          name: parsed.data.name,
          description: parsed.data.description || null,
          category: parsed.data.category,
          totalFee: parsed.data.totalFee,
          durationMonths: parsed.data.durationMonths,
          emiMonths: parsed.data.emiMonths,
        },
      });
      res.status(201).json(created);
    } catch (err) {
      console.error("[EMI] Create course error:", err);
      res.status(500).json({ message: "Failed to create course." });
    }
  });

  app.post("/api/emi/courses/sync-rightway", requireAuth, requireAdmin, async (req, res) => {
    try {
      const result = await syncRightwayCatalog();
      res.json({ success: true, ...result });
    } catch (err) {
      console.error("[EMI] Sync Rightway courses error:", err);
      res.status(500).json({ message: "Failed to sync Rightway Skill Builder courses." });
    }
  });

  app.patch(["/api/courses/:id", "/api/emi/courses/:id"], requireAuth, requireAdmin, async (req, res) => {
    try {
      const parsed = updateCourseSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ message: parsed.error.errors[0]?.message || "Invalid update data." });
      }
      const updated = await prisma.emiCourse.update({
        where: { id: req.params.id },
        data: parsed.data,
      });
      res.json(updated);
    } catch (err) {
      res.status(500).json({ message: "Failed to update course." });
    }
  });

  // Soft delete so existing enrollments keep their course record
  app.delete(["/api/courses/:id", "/api/emi/courses/:id"], requireAuth, requireAdmin, async (req, res) => {
    try {
      const updated = await prisma.emiCourse.update({
        where: { id: req.params.id },
        data: { active: false },
      });
      res.json(updated);
    } catch (err) {
      res.status(500).json({ message: "Failed to remove course." });
    }
  });

  /* =========================================================
     ENROLLMENTS & EMI SCHEDULE
     ========================================================= */

  async function createEnrollmentForUser(userId, courseId, paymentMode, studyMode = "ONLINE") {
    const course = await prisma.emiCourse.findUnique({ where: { id: courseId } });
    if (!course || !course.active) {
      const e = new Error("Course not found.");
      e.status = 404;
      throw e;
    }

    const already = await prisma.emiEnrollment.findUnique({
      where: { userId_courseId: { userId, courseId: course.id } },
    });
    if (already) {
      const e = new Error("Already enrolled in this course.");
      e.status = 400;
      throw e;
    }

    const start = new Date();
    const end = new Date(start);
    end.setMonth(end.getMonth() + course.durationMonths);
    const schedule = buildSchedule(Number(course.totalFee), course.emiMonths, start);

    return prisma.emiEnrollment.create({
      data: {
        userId,
        courseId: course.id,
        paymentMode,
        studyMode,
        startDate: start,
        endDate: end,
        installments: { create: schedule },
        ...(paymentMode === "AUTOPAY" ? { mandate: { create: {} } } : {}),
      },
      include: { installments: { orderBy: { sequence: "asc" } }, course: true },
    });
  }

  app.post("/api/enrollments", requireAuth, async (req, res) => {
    try {
      const parsed = enrollSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ message: parsed.error.errors[0]?.message || "Invalid enrollment request." });
      }
      const enrollment = await createEnrollmentForUser(
        req.user._id,
        parsed.data.courseId,
        parsed.data.paymentMode,
        parsed.data.studyMode
      );
      res.status(201).json(enrollment);
    } catch (err) {
      res.status(err.status || 500).json({ message: err.message || "Failed to enroll." });
    }
  });

  // Admin: enroll a student into an EMI course manually
  app.post("/api/emi/admin/enrollments", requireAuth, requireAdmin, async (req, res) => {
    try {
      const schema = enrollSchema.extend({ userId: z.string().min(1, "userId is required.") });
      const parsed = schema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ message: parsed.error.errors[0]?.message || "Invalid enrollment data." });
      }
      const student = await prisma.user.findUnique({ where: { id: parsed.data.userId } });
      if (!student || student.deletedAt) {
        return res.status(404).json({ message: "Student not found." });
      }
      const enrollment = await createEnrollmentForUser(
        parsed.data.userId,
        parsed.data.courseId,
        parsed.data.paymentMode,
        parsed.data.studyMode
      );
      res.status(201).json(enrollment);
    } catch (err) {
      res.status(err.status || 500).json({ message: err.message || "Failed to create enrollment." });
    }
  });

  app.get("/api/upi-config", (req, res) => {
    res.json({
      upiId: (process.env.UPI_ID || "guruprasath.k1212@ybl").trim(),
      payeeName: (process.env.UPI_PAYEE_NAME || "Rightway Institute").trim(),
    });
  });

  app.get("/api/enrollments/mine", requireAuth, async (req, res) => {
    try {
      const rows = await prisma.emiEnrollment.findMany({
        where: { userId: req.user._id },
        include: {
          course: true,
          installments: {
            orderBy: { sequence: "asc" },
            include: {
              payments: {
                orderBy: { createdAt: "desc" },
                take: 3,
              },
            },
          },
        },
        orderBy: { createdAt: "desc" },
      });
      res.json(
        rows.map((e) => {
          const paidCount = e.installments.filter((i) => i.status === "PAID").length;
          return {
            ...e,
            unlocked: paidCount > 0,
            emi: {
              startDate: e.startDate,
              endDate: e.endDate,
              paid: paidCount,
              pending: e.installments.filter((i) => i.status !== "PAID").length,
            },
          };
        })
      );
    } catch (err) {
      res.status(500).json({ message: "Failed to load enrollments." });
    }
  });

  app.get("/api/enrollments/mine/stats", requireAuth, async (req, res) => {
    try {
      const rows = await prisma.emiEnrollment.findMany({ where: { userId: req.user._id } });
      res.json({
        courseTypes: rows.length,
        completed: rows.filter((r) => r.status === "COMPLETED").length,
        completedProjects: rows.reduce((sum, r) => sum + (r.projectsDone || 0), 0),
      });
    } catch (err) {
      res.status(500).json({ message: "Failed to load enrollment stats." });
    }
  });

  app.patch(["/api/enrollments/:id/progress", "/api/emi/enrollments/:id/progress"], requireAuth, requireAdmin, async (req, res) => {
    try {
      const parsed = progressSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ message: parsed.error.errors[0]?.message || "Invalid progress values." });
      }
      const existing = await prisma.emiEnrollment.findUnique({
        where: { id: req.params.id },
        include: { course: true },
      });
      if (!existing) return res.status(404).json({ message: "Enrollment not found." });

      const done = parsed.data.progressPercent === 100;
      const updated = await prisma.emiEnrollment.update({
        where: { id: req.params.id },
        data: {
          progressPercent: parsed.data.progressPercent,
          projectsDone: parsed.data.projectsDone,
          status: done ? "COMPLETED" : existing.status,
        },
      });

      if (done && existing.status !== "COMPLETED") {
        await prisma.emiCertificate.create({
          data: {
            userId: existing.userId,
            title: `${existing.course.name} - Certificate of Completion`,
          },
        });
        await prisma.emiNotification.create({
          data: {
            userId: existing.userId,
            title: "Course completed",
            body: `Congratulations! You completed ${existing.course.name}.`,
          },
        });
      }

      res.json(updated);
    } catch (err) {
      console.error("[EMI] Update progress error:", err);
      res.status(500).json({ message: "Failed to update progress." });
    }
  });

  app.get(["/api/enrollments/admin/all", "/api/emi/admin/enrollments"], requireAuth, requireAdmin, async (req, res) => {
    try {
      const rows = await prisma.emiEnrollment.findMany({
        include: {
          user: { select: { id: true, name: true, email: true, studentId: true } },
          course: true,
          installments: { orderBy: { sequence: "asc" } },
        },
        orderBy: { createdAt: "desc" },
      });
      res.json(rows);
    } catch (err) {
      res.status(500).json({ message: "Failed to load enrollments." });
    }
  });

  /* =========================================================
     PAYMENTS & RECEIPTS
     ========================================================= */

  async function markPaymentSuccess(paymentId, gatewayPaymentId) {
    return prisma.$transaction(async (tx) => {
      const payment = await tx.emiPayment.update({
        where: { id: paymentId },
        data: {
          status: "SUCCESS",
          ...(gatewayPaymentId ? { gatewayPaymentId } : {}),
          receiptNo: `RCT-${Date.now()}-${paymentId.slice(0, 4).toUpperCase()}`,
        },
      });
      await tx.emiInstallment.update({
        where: { id: payment.installmentId },
        data: { status: "PAID", paidAt: new Date() },
      });
      return payment;
    });
  }

  app.post("/api/payments/initiate", requireAuth, async (req, res) => {
    try {
      const { installmentId, utrNumber, upiApp } = req.body || {};
      if (!installmentId) return res.status(400).json({ message: "installmentId is required." });

      const inst = await prisma.emiInstallment.findUnique({
        where: { id: String(installmentId) },
        include: { enrollment: true },
      });
      if (!inst) return res.status(404).json({ message: "Instalment not found." });
      if (inst.enrollment.userId !== req.user._id) return res.status(403).json({ message: "Forbidden." });
      if (inst.status === "PAID") return res.status(400).json({ message: "Already paid." });

      let cleanUtr = null;
      if (utrNumber !== undefined && utrNumber !== null && String(utrNumber).trim() !== "") {
        cleanUtr = String(utrNumber).trim().toUpperCase();
        if (!/^[A-Z0-9]{6,35}$/.test(cleanUtr)) {
          return res.status(400).json({ message: "Please enter a valid 12-digit UPI Ref / UTR number." });
        }
        const duplicateUtr = await prisma.emiPayment.findFirst({
          where: { gatewayPaymentId: cleanUtr },
        });
        if (duplicateUtr && duplicateUtr.installmentId !== inst.id) {
          return res.status(400).json({ message: "This UPI Ref / UTR number has already been submitted." });
        }
      }

      const cleanApp = String(upiApp || "UPI")
        .trim()
        .toUpperCase()
        .replace(/[^A-Z0-9]/g, "") || "UPI";
      const orderRef = cleanUtr
        ? `UPI_${cleanApp}_${crypto.randomUUID().slice(0, 8).toUpperCase()}`
        : `order_${crypto.randomUUID()}`;

      // Reuse an existing unverified PENDING payment for this installment if the student submits/updates UTR
      const existingPending = await prisma.emiPayment.findFirst({
        where: { installmentId: inst.id, status: "PENDING" },
        orderBy: { createdAt: "desc" },
      });

      const payment = existingPending
        ? await prisma.emiPayment.update({
            where: { id: existingPending.id },
            data: {
              gatewayOrderId: orderRef,
              ...(cleanUtr ? { gatewayPaymentId: cleanUtr } : {}),
            },
          })
        : await prisma.emiPayment.create({
            data: {
              installmentId: inst.id,
              amount: inst.amount,
              mode: "MANUAL",
              gatewayOrderId: orderRef,
              ...(cleanUtr ? { gatewayPaymentId: cleanUtr } : {}),
            },
          });

      res.status(201).json(payment);
    } catch (err) {
      console.error("[EMI] Initiate payment error:", err);
      res.status(500).json({ message: "Failed to initiate payment." });
    }
  });

  app.get("/api/payments/mine", requireAuth, async (req, res) => {
    try {
      const rows = await prisma.emiPayment.findMany({
        where: { installment: { enrollment: { userId: req.user._id } } },
        include: {
          installment: {
            include: {
              enrollment: { include: { course: true } },
            },
          },
        },
        orderBy: { createdAt: "desc" },
      });
      res.json(rows);
    } catch (err) {
      res.status(500).json({ message: "Failed to load payment history." });
    }
  });

  app.get("/api/payments/:id/receipt", requireAuth, async (req, res) => {
    try {
      const p = await prisma.emiPayment.findUnique({
        where: { id: req.params.id },
        include: {
          installment: {
            include: {
              enrollment: { include: { course: true, user: true } },
            },
          },
        },
      });
      if (!p || p.status !== "SUCCESS") return res.status(404).json({ message: "Receipt not available." });
      const owner = p.installment.enrollment.userId;
      if (req.user.role !== "admin" && owner !== req.user._id) {
        return res.status(403).json({ message: "Forbidden." });
      }
      res.json({
        receiptNo: p.receiptNo,
        date: p.createdAt,
        student: p.installment.enrollment.user.name,
        course: p.installment.enrollment.course.name,
        instalment: p.installment.sequence,
        amount: p.amount,
        gatewayPaymentId: p.gatewayPaymentId,
      });
    } catch (err) {
      res.status(500).json({ message: "Failed to load receipt." });
    }
  });

  app.post("/api/payments/webhook", async (req, res) => {
    try {
      const secret = process.env.GATEWAY_WEBHOOK_SECRET || "";
      if (!secret) {
        return res.status(503).json({ message: "Webhook secret not configured." });
      }
      const signature = req.headers["x-gateway-signature"] || "";
      const payloadStr = JSON.stringify(req.body || {});
      const expected = crypto.createHmac("sha256", secret).update(payloadStr).digest("hex");
      const given = Buffer.from(String(signature), "utf8");
      const want = Buffer.from(expected, "utf8");
      if (given.length !== want.length || !crypto.timingSafeEqual(given, want)) {
        return res.status(401).json({ message: "Bad signature." });
      }

      const { event, orderId, paymentId } = req.body || {};
      const payment = await prisma.emiPayment.findFirst({ where: { gatewayOrderId: orderId } });
      if (!payment) return res.status(404).json({ message: "Unknown order." });
      if (payment.status === "SUCCESS") return res.json({ ok: true, duplicate: true });

      if (event === "payment.success") {
        await markPaymentSuccess(payment.id, paymentId);
      } else if (event === "payment.failed") {
        await prisma.emiPayment.update({ where: { id: payment.id }, data: { status: "FAILED" } });
      }

      recordAuditLog({
        action: `emi_webhook_${event}`,
        ip: req.ip,
        userAgent: req.headers["user-agent"],
        details: { paymentId: payment.id, orderId },
      });

      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ message: "Webhook processing error." });
    }
  });

  app.get(["/api/payments", "/api/emi/payments"], requireAuth, requireAdmin, async (req, res) => {
    try {
      const status = req.query.status ? String(req.query.status).toUpperCase() : "";
      const allowed = ["PENDING", "SUCCESS", "FAILED", "CANCELLED"];
      const where = allowed.includes(status) ? { status } : {};

      const rows = await prisma.emiPayment.findMany({
        where,
        include: {
          installment: {
            include: {
              enrollment: {
                include: {
                  user: { select: { id: true, name: true, email: true, studentId: true } },
                  course: true,
                },
              },
            },
          },
        },
        orderBy: { createdAt: "desc" },
        take: 200,
      });
      res.json(rows);
    } catch (err) {
      res.status(500).json({ message: "Failed to load payments." });
    }
  });

  app.post(["/api/payments/:id/verify", "/api/emi/payments/:id/verify"], requireAuth, requireAdmin, async (req, res) => {
    try {
      const existing = await prisma.emiPayment.findUnique({
        where: { id: req.params.id },
        include: {
          installment: {
            include: {
              enrollment: { include: { course: true } },
            },
          },
        },
      });
      if (!existing) return res.status(404).json({ message: "Payment not found." });
      if (existing.status === "SUCCESS") return res.json(existing);

      const done = await markPaymentSuccess(existing.id);

      const enrollment = existing.installment?.enrollment;
      if (enrollment?.userId) {
        const courseName = enrollment.course?.name || "your course";
        const seq = existing.installment?.sequence ?? 1;
        const utrText = existing.gatewayPaymentId ? ` (UTR: ${existing.gatewayPaymentId})` : "";
        await prisma.emiNotification
          .create({
            data: {
              userId: enrollment.userId,
              title: "Payment Verified · Course Unlocked",
              body: `Your ₹${Number(existing.amount).toLocaleString("en-IN")} payment${utrText} for ${courseName} (EMI ${seq}) is verified. Your course is now unlocked!`,
            },
          })
          .catch(() => {});
      }

      recordAuditLog({
        adminId: req.user._id,
        adminEmail: req.user.email,
        action: "emi_payment_verified",
        ip: req.ip,
        userAgent: req.headers["user-agent"],
        details: { paymentId: existing.id, amount: Number(existing.amount), receiptNo: done.receiptNo },
      });

      res.json(done);
    } catch (err) {
      console.error("[EMI] Verify payment error:", err);
      res.status(500).json({ message: "Failed to verify payment." });
    }
  });

  /* =========================================================
     NOTIFICATIONS
     ========================================================= */

  app.get("/api/notifications/mine", requireAuth, async (req, res) => {
    try {
      const rows = await prisma.emiNotification.findMany({
        where: { userId: req.user._id },
        orderBy: { createdAt: "desc" },
        take: 50,
      });
      res.json(rows);
    } catch (err) {
      res.status(500).json({ message: "Failed to load notifications." });
    }
  });

  app.patch("/api/notifications/:id/read", requireAuth, async (req, res) => {
    try {
      await prisma.emiNotification.updateMany({
        where: { id: req.params.id, userId: req.user._id },
        data: { read: true },
      });
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ message: "Failed to mark notification as read." });
    }
  });

  /* =========================================================
     EMI ADMIN DASHBOARD & STUDENTS
     ========================================================= */

  app.get("/api/emi/admin/dashboard", requireAuth, requireAdmin, async (req, res) => {
    try {
      const monthStart = new Date();
      monthStart.setDate(1);
      monthStart.setHours(0, 0, 0, 0);

      // Single round-trip aggregate query with transient retry for Supabase pooler
      const [row] = await withDbRetry(() => prisma.$queryRaw`
        SELECT
          (SELECT COUNT(*)::int FROM "users" WHERE LOWER("role") = 'student' AND "deletedAt" IS NULL) AS "totalStudents",
          (SELECT COUNT(*)::int FROM "emi_courses" WHERE "active" = true) AS "activeCourses",
          (SELECT COUNT(*)::int FROM "emi_enrollments") AS "totalEnrolments",
          (SELECT COUNT(*)::int FROM "emi_enrollments" WHERE "status" = 'COMPLETED') AS "completedEnrolments",
          (SELECT COALESCE(SUM("amount"), 0)::float8 FROM "emi_payments" WHERE "status" = 'SUCCESS') AS "feesCollected",
          (SELECT COALESCE(SUM("amount"), 0)::float8 FROM "emi_installments" WHERE "status" <> 'PAID') AS "pendingEmiAmount",
          (SELECT COALESCE(SUM("amount"), 0)::float8 FROM "emi_payments" WHERE "status" = 'SUCCESS' AND "createdAt" >= ${monthStart}) AS "monthlyRevenue",
          (SELECT COUNT(*)::int FROM "emi_payments" WHERE "status" = 'FAILED') AS "failedPayments"
      `);

      res.json({
        totalStudents: Number(row?.totalStudents ?? 0),
        activeCourses: Number(row?.activeCourses ?? 0),
        totalEnrolments: Number(row?.totalEnrolments ?? 0),
        completedEnrolments: Number(row?.completedEnrolments ?? 0),
        feesCollected: Number(row?.feesCollected ?? 0),
        pendingEmiAmount: Number(row?.pendingEmiAmount ?? 0),
        monthlyRevenue: Number(row?.monthlyRevenue ?? 0),
        failedPayments: Number(row?.failedPayments ?? 0),
      });
    } catch (err) {
      console.error("[EMI] Dashboard stats error:", err);
      res.status(500).json({ message: "Failed to load EMI dashboard stats." });
    }
  });

  app.get("/api/emi/admin/students", requireAuth, requireAdmin, async (req, res) => {
    try {
      const students = await prisma.user.findMany({
        where: { role: "student", deletedAt: null },
        select: {
          id: true,
          name: true,
          email: true,
          phone: true,
          address: true,
          studentId: true,
          createdAt: true,
          emiEnrollments: {
            include: {
              course: { select: { id: true, name: true, totalFee: true, emiMonths: true } },
              installments: { orderBy: { sequence: "asc" } },
            },
            orderBy: { createdAt: "desc" },
          },
        },
        orderBy: { createdAt: "desc" },
      });

      res.json(
        students.map((s) => ({
          ...s,
          enrollments: s.emiEnrollments,
        }))
      );
    } catch (err) {
      console.error("[EMI] Admin students error:", err);
      res.status(500).json({ message: "Failed to load EMI students." });
    }
  });

  app.get("/api/emi/admin/students/:id", requireAuth, requireAdmin, async (req, res) => {
    try {
      const student = await prisma.user.findUnique({
        where: { id: req.params.id },
        select: {
          id: true,
          name: true,
          email: true,
          phone: true,
          address: true,
          studentId: true,
          createdAt: true,
          emiEnrollments: {
            include: {
              course: true,
              installments: { orderBy: { sequence: "asc" } },
            },
          },
        },
      });
      if (!student) return res.status(404).json({ message: "Student not found." });
      res.json({ ...student, enrollments: student.emiEnrollments });
    } catch (err) {
      res.status(500).json({ message: "Failed to load student EMI details." });
    }
  });

  /* =========================================================
     STUDENT STUDY CALENDAR / ATTENDANCE
     ========================================================= */

  function todayDateKey() {
    const now = new Date();
    const y = now.getFullYear();
    const m = String(now.getMonth() + 1).padStart(2, "0");
    const d = String(now.getDate()).padStart(2, "0");
    return `${y}-${m}-${d}`;
  }

  app.get("/api/attendance/mine", requireAuth, async (req, res) => {
    try {
      const monthParam =
        typeof req.query.month === "string" && /^\d{4}-\d{2}$/.test(req.query.month)
          ? req.query.month
          : todayDateKey().slice(0, 7);

      const allRecords = await withDbRetry(() =>
        prisma.emiAttendance.findMany({
          where: { userId: req.user._id },
          orderBy: { date: "desc" },
        })
      );

      const monthRecords = allRecords.filter((r) => r.date.startsWith(monthParam));

      res.json({
        month: monthParam,
        monthDaysCount: monthRecords.length,
        totalStudyDays: allRecords.length,
        records: monthRecords,
        allDates: allRecords.map((r) => r.date),
      });
    } catch (err) {
      console.error("[EMI] Attendance fetch error:", err);
      res.status(500).json({ message: "Failed to load attendance calendar." });
    }
  });

  app.post("/api/attendance/mark", requireAuth, async (req, res) => {
    try {
      const parsed = attendanceMarkSchema.safeParse(req.body || {});
      if (!parsed.success) {
        return res.status(400).json({ message: parsed.error.errors[0]?.message || "Invalid attendance payload." });
      }
      const dateKey = parsed.data.date || todayDateKey();
      const todayKey = todayDateKey();
      if (dateKey > todayKey) {
        return res.status(400).json({ message: "Cannot mark attendance for a future date." });
      }

      const existing = await prisma.emiAttendance.findUnique({
        where: { userId_date: { userId: req.user._id, date: dateKey } },
      });

      if (existing && parsed.data.action === "toggle") {
        await prisma.emiAttendance.delete({ where: { id: existing.id } });
        return res.json({ marked: false, date: dateKey });
      }

      const saved = await prisma.emiAttendance.upsert({
        where: { userId_date: { userId: req.user._id, date: dateKey } },
        update: { studyMode: parsed.data.studyMode, note: parsed.data.note ?? null },
        create: {
          userId: req.user._id,
          date: dateKey,
          studyMode: parsed.data.studyMode,
          note: parsed.data.note ?? null,
        },
      });
      res.status(201).json({ marked: true, record: saved, date: dateKey });
    } catch (err) {
      console.error("[EMI] Attendance mark error:", err);
      res.status(500).json({ message: "Failed to mark attendance." });
    }
  });
}

module.exports = { registerEmiRoutes };
