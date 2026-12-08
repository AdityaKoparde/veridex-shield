import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { useLanguage } from '../contexts/LanguageContext';

export type ShieldPosture = 'Safe' | 'Suspicious' | 'Potentially Fraudulent';

interface ThreeShieldSceneProps {
  posture: ShieldPosture;
  activeStage: number; // 0=All, 1=Detect, 2=Certify, 3=Contain, 4=Escalate
  onSelectStage?: (stage: number) => void;
}

const STAGE_DETAILS = [
  {
    id: 1,
    title: '01. Detect',
    subtitle: 'Deterministic NLP + URL Parser + Neural AI / Web Shield',
    detail: 'Inspects SMS, Kanglish forwards, URLs, payment requests, screenshots, and .APK signatures in volatile RAM.',
  },
  {
    id: 2,
    title: '02. Certify',
    subtitle: 'Client-Side SHA-256 + Tamper-Evident Forensic PDF',
    detail: 'Computes exact SHA-256 digest via Web Crypto API and embeds Section 65B / BSA preservation guidance.',
  },
  {
    id: 3,
    title: '03. Contain (Self-Solve)',
    subtitle: 'StopNCII · Bank Freeze Mailto · Chakshu · Chain-Breaker',
    detail: 'Stops ongoing harm inside the Golden Hour before complex portal filings.',
  },
  {
    id: 4,
    title: '04. Escalate (Govt)',
    subtitle: '1930 · cybercrime.gov.in · Sanchar Saathi · GAC · RBI',
    detail: 'Generates pre-formatted incident summaries and routes directly to official Indian statutory portals.',
  },
];

function createBrushedMetalTexture(): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#888888';
    ctx.fillRect(0, 0, 256, 256);
    for (let y = 0; y < 256; y++) {
      const shade = 115 + Math.floor(Math.sin(y * 0.7) * 18 + (y % 3) * 7);
      ctx.fillStyle = `rgb(${shade},${shade},${shade})`;
      ctx.fillRect(0, y, 256, 1);
    }
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(2, 2);
  return tex;
}

function createContactShadowTexture(): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(128, 128, 12, 128, 128, 120);
    grad.addColorStop(0, 'rgba(2, 6, 23, 0.58)');
    grad.addColorStop(0.55, 'rgba(2, 6, 23, 0.22)');
    grad.addColorStop(1, 'rgba(2, 6, 23, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 256, 256);
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function createShieldShape(scale: number): THREE.Shape {
  const s = new THREE.Shape();
  s.moveTo(0, 1.35 * scale);
  s.lineTo(1.05 * scale, 0.92 * scale);
  s.lineTo(0.95 * scale, -0.18 * scale);
  s.quadraticCurveTo(0.75 * scale, -0.95 * scale, 0, -1.42 * scale);
  s.quadraticCurveTo(-0.75 * scale, -0.95 * scale, -0.95 * scale, -0.18 * scale);
  s.lineTo(-1.05 * scale, 0.92 * scale);
  s.closePath();
  return s;
}

export const ThreeShieldScene: React.FC<ThreeShieldSceneProps> = ({
  posture,
  activeStage,
  onSelectStage,
}) => {
  const { t, tVerdict } = useLanguage();
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [explodeAmount, setExplodeAmount] = useState(0.25);
  const [cameraPreset, setCameraPreset] = useState<'front' | 'orbit' | 'top'>('front');
  const [dockCollapsed, setDockCollapsed] = useState(false);
  const [webglUnavailable, setWebglUnavailable] = useState(false);

  const postureRef = useRef<ShieldPosture>(posture);
  const stageRef = useRef<number>(activeStage);
  const explodeRef = useRef<number>(explodeAmount);
  const presetRef = useRef<'front' | 'orbit' | 'top'>(cameraPreset);
  const onSelectStageRef = useRef(onSelectStage);
  const requestRenderFnRef = useRef<(() => void) | null>(null);
  const transitionCamRef = useRef<boolean>(false);

  useEffect(() => {
    postureRef.current = posture;
    requestRenderFnRef.current?.();
  }, [posture]);

  useEffect(() => {
    stageRef.current = activeStage;
    requestRenderFnRef.current?.();
  }, [activeStage]);

  useEffect(() => {
    explodeRef.current = explodeAmount;
    requestRenderFnRef.current?.();
  }, [explodeAmount]);

  useEffect(() => {
    presetRef.current = cameraPreset;
    transitionCamRef.current = true;
    requestRenderFnRef.current?.();
  }, [cameraPreset]);

  useEffect(() => {
    onSelectStageRef.current = onSelectStage;
  }, [onSelectStage]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const isSoftwareGl = (() => {
      try {
        const probe = document.createElement('canvas').getContext('webgl2');
        if (!probe) return true;
        const ext = probe.getExtension('WEBGL_debug_renderer_info');
        const param = ext ? ext.UNMASKED_RENDERER_WEBGL : probe.RENDERER;
        const gpu = String(probe.getParameter(param));
        probe.getExtension('WEBGL_lose_context')?.loseContext();
        return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
      } catch {
        return true;
      }
    })();

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        powerPreference: 'high-performance',
      });
    } catch {
      setWebglUnavailable(true);
      return;
    }

    const width = container.clientWidth || 960;
    const height = container.clientHeight || 540;
    renderer.setSize(width, height);
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.08;
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const bgHex = 0x0b1220;
    scene.background = new THREE.Color(bgHex);
    scene.fog = new THREE.FogExp2(bgHex, 0.042);

    const pmrem = new THREE.PMREMGenerator(renderer);
    scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
    pmrem.dispose();

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
    camera.position.set(0, 2.3, 6.4);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.06;
    controls.minDistance = 3.5;
    controls.maxDistance = 12;
    controls.maxPolarAngle = Math.PI * 0.48;
    controls.target.set(0, 1.35, 0);

    // Three-point studio lighting + cool hemisphere fill
    const hemiLight = new THREE.HemisphereLight(0x93c5fd, 0x1e293b, 0.75);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff4e6, 2.2);
    keyLight.position.set(4.5, 7.5, 5.5);
    keyLight.castShadow = !isSoftwareGl;
    keyLight.shadow.mapSize.width = 1024;
    keyLight.shadow.mapSize.height = 1024;
    keyLight.shadow.camera.left = -4.5;
    keyLight.shadow.camera.right = 4.5;
    keyLight.shadow.camera.top = 4.5;
    keyLight.shadow.camera.bottom = -4.5;
    keyLight.shadow.bias = -0.0005;
    keyLight.shadow.normalBias = 0.02;
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.15);
    rimLight.position.set(-4.5, 4.0, -5.0);
    scene.add(rimLight);

    const brushedMap = createBrushedMetalTexture();
    brushedMap.anisotropy = renderer.capabilities.getMaxAnisotropy();

    // Grounded architectural studio deck
    const floorGeo = new THREE.CylinderGeometry(8.5, 8.8, 0.2, 48);
    const floorMat = new THREE.MeshStandardMaterial({
      color: 0x111a2e,
      roughness: 0.85,
      metalness: 0.15,
    });
    const floorMesh = new THREE.Mesh(floorGeo, floorMat);
    floorMesh.position.y = -0.1;
    floorMesh.receiveShadow = true;
    scene.add(floorMesh);

    const ringDecalGeo = new THREE.RingGeometry(2.15, 2.22, 64);
    ringDecalGeo.rotateX(-Math.PI / 2);
    const ringDecalMat = new THREE.MeshStandardMaterial({
      color: 0x3b82f6,
      roughness: 0.35,
      metalness: 0.6,
      polygonOffset: true,
      polygonOffsetFactor: -1,
      polygonOffsetUnits: -1,
    });
    const floorRing = new THREE.Mesh(ringDecalGeo, ringDecalMat);
    floorRing.position.y = 0.02;
    scene.add(floorRing);

    const shadowTex = createContactShadowTexture();
    const shadowPlane = new THREE.Mesh(
      new THREE.CircleGeometry(1.95, 48),
      new THREE.MeshBasicMaterial({ map: shadowTex, transparent: true, depthWrite: false, opacity: 0.72 })
    );
    shadowPlane.rotation.x = -Math.PI / 2;
    shadowPlane.position.y = 0.015;
    scene.add(shadowPlane);

    // Composite 10-part Procedural Shield Group pivoted at bottom-center (y=0)
    const assemblyGroup = new THREE.Group();
    scene.add(assemblyGroup);

    // 1. Pedestal Base (LatheGeometry)
    const lathePts = [
      new THREE.Vector2(0, 0),
      new THREE.Vector2(1.45, 0),
      new THREE.Vector2(1.38, 0.14),
      new THREE.Vector2(1.12, 0.22),
      new THREE.Vector2(1.08, 0.34),
      new THREE.Vector2(0, 0.34),
    ];
    const plinthGeo = new THREE.LatheGeometry(lathePts, 40);
    const plinthMat = new THREE.MeshStandardMaterial({
      color: 0x1e293b,
      roughness: 0.72,
      metalness: 0.28,
    });
    const plinthMesh = new THREE.Mesh(plinthGeo, plinthMat);
    plinthMesh.castShadow = true;
    plinthMesh.receiveShadow = true;
    assemblyGroup.add(plinthMesh);

    // 2. Plinth Accent Collar
    const collarGeo = new THREE.TorusGeometry(1.1, 0.04, 16, 48);
    collarGeo.rotateX(Math.PI / 2);
    const titaniumMat = new THREE.MeshPhysicalMaterial({
      color: 0xcbd5e1,
      roughness: 0.2,
      metalness: 0.92,
      anisotropy: 0.7,
      roughnessMap: brushedMap,
    });
    const collarMesh = new THREE.Mesh(collarGeo, titaniumMat);
    collarMesh.position.y = 0.34;
    assemblyGroup.add(collarMesh);

    // Shield Pivot Core at y = 1.85
    const shieldCoreGroup = new THREE.Group();
    shieldCoreGroup.position.set(0, 1.88, 0);
    assemblyGroup.add(shieldCoreGroup);

    // 3. Rear Armored Backplate (ExtrudeGeometry)
    const backShape = createShieldShape(1.0);
    const backGeo = new THREE.ExtrudeGeometry(backShape, {
      depth: 0.16,
      bevelEnabled: true,
      bevelThickness: 0.04,
      bevelSize: 0.04,
      bevelSegments: 3,
    });
    backGeo.center();
    const backMat = new THREE.MeshStandardMaterial({
      color: 0x1e293b,
      roughness: 0.78,
      metalness: 0.25,
    });
    const backPlate = new THREE.Mesh(backGeo, backMat);
    backPlate.castShadow = true;
    shieldCoreGroup.add(backPlate);

    // 4. Brushed Titanium Bezel Rim
    const rimShape = createShieldShape(0.86);
    const rimGeo = new THREE.ExtrudeGeometry(rimShape, {
      depth: 0.08,
      bevelEnabled: true,
      bevelThickness: 0.03,
      bevelSize: 0.03,
      bevelSegments: 3,
    });
    rimGeo.center();
    const bezelPlate = new THREE.Mesh(rimGeo, titaniumMat);
    bezelPlate.castShadow = true;
    shieldCoreGroup.add(bezelPlate);

    // 5. Optical Glass Front Lens
    const lensShape = createShieldShape(0.68);
    const lensGeo = new THREE.ExtrudeGeometry(lensShape, {
      depth: 0.05,
      bevelEnabled: true,
      bevelThickness: 0.02,
      bevelSize: 0.02,
      bevelSegments: 2,
    });
    lensGeo.center();
    const lensMat = new THREE.MeshPhysicalMaterial({
      color: 0x38bdf8,
      roughness: 0.08,
      metalness: 0.05,
      clearcoat: 1.0,
      transmission: isSoftwareGl ? 0 : 0.85,
      transparent: true,
      opacity: isSoftwareGl ? 0.38 : 1.0,
      ior: 1.55,
      thickness: 0.6,
    });
    const lensMesh = new THREE.Mesh(lensGeo, lensMat);
    shieldCoreGroup.add(lensMesh);

    // 6. Central Cryptographic Core Emblem (Octahedron + Halo)
    const coreCrystal = new THREE.Mesh(
      new THREE.OctahedronGeometry(0.28, 0),
      new THREE.MeshStandardMaterial({
        color: 0x3b82f6,
        emissive: 0x1d4ed8,
        emissiveIntensity: 0.8,
        roughness: 0.18,
        metalness: 0.85,
      })
    );
    shieldCoreGroup.add(coreCrystal);

    // 7. Orbital Telemetry Ring (TubeGeometry)
    const orbitGeo = new THREE.TorusGeometry(1.62, 0.028, 12, 64);
    const orbitMat = new THREE.MeshStandardMaterial({
      color: 0x64748b,
      roughness: 0.3,
      metalness: 0.8,
    });
    const orbitRing = new THREE.Mesh(orbitGeo, orbitMat);
    orbitRing.rotation.x = Math.PI * 0.36;
    shieldCoreGroup.add(orbitRing);

    // 8-11. Four Articulated Pipeline Stage Nodes (Detect, Certify, Contain, Escalate)
    const nodePositions: [number, number, number][] = [
      [-1.52, 0.78, 0.1],
      [1.52, 0.78, 0.1],
      [1.52, -0.78, 0.1],
      [-1.52, -0.78, 0.1],
    ];
    const nodeGroups: THREE.Group[] = [];
    const nodeClickTargets: THREE.Object3D[] = [];
    const nodeAccentMats: THREE.MeshStandardMaterial[] = [];

    nodePositions.forEach((pos, idx) => {
      const stageId = idx + 1;
      const g = new THREE.Group();
      g.position.set(pos[0], pos[1], pos[2]);

      const podBody = new THREE.Mesh(
        new THREE.CylinderGeometry(0.24, 0.24, 0.16, 20),
        new THREE.MeshStandardMaterial({ color: 0x334155, roughness: 0.65, metalness: 0.3 })
      );
      podBody.rotation.x = Math.PI / 2;
      podBody.layers.enable(1);
      podBody.userData.stageId = stageId;

      const podCoreMat = new THREE.MeshStandardMaterial({
        color: 0x38bdf8,
        emissive: 0x0284c7,
        emissiveIntensity: 0.65,
        roughness: 0.2,
        metalness: 0.75,
      });
      const podCore = new THREE.Mesh(new THREE.SphereGeometry(0.14, 18, 18), podCoreMat);
      podCore.position.z = 0.08;
      podCore.layers.enable(1);
      podCore.userData.stageId = stageId;

      const strutCurve = new THREE.LineCurve3(
        new THREE.Vector3(0, 0, -0.05),
        new THREE.Vector3(-pos[0] * 0.42, -pos[1] * 0.42, -0.1)
      );
      const strut = new THREE.Mesh(
        new THREE.TubeGeometry(strutCurve, 4, 0.025, 8, false),
        titaniumMat
      );

      g.add(podBody, podCore, strut);
      shieldCoreGroup.add(g);
      nodeGroups.push(g);
      nodeAccentMats.push(podCoreMat);
      nodeClickTargets.push(podBody, podCore);
    });

    const raycaster = new THREE.Raycaster();
    raycaster.layers.set(1);
    const pointer = new THREE.Vector2();
    const targetCamPos = new THREE.Vector3();
    const targetLook = new THREE.Vector3(0, 1.65, 0);

    let currentExplode = explodeRef.current;
    let frameId = 0;
    let renderBusy = false;
    let renderDirty = false;
    let lastTime = performance.now();

    function applyVisualState(dt: number): boolean {
      let needsAnotherFrame = false;

      // Posture color mapping
      const postureColors: Record<ShieldPosture, { base: number; emissive: number }> = {
        Safe: { base: 0x10b981, emissive: 0x047857 },
        Suspicious: { base: 0xf59e0b, emissive: 0xb45309 },
        'Potentially Fraudulent': { base: 0xef4444, emissive: 0xb91c1c },
      };
      const pc = postureColors[postureRef.current];
      const coreMat = coreCrystal.material as THREE.MeshStandardMaterial;
      coreMat.color.setHex(pc.base);
      coreMat.emissive.setHex(pc.emissive);
      ringDecalMat.color.setHex(pc.base);

      // Exploded view damping
      const targetExplode = explodeRef.current;
      if (Math.abs(currentExplode - targetExplode) > 0.002) {
        currentExplode = THREE.MathUtils.damp(currentExplode, targetExplode, 7, dt);
        needsAnotherFrame = true;
      } else {
        currentExplode = targetExplode;
      }

      backPlate.position.z = -0.16 - currentExplode * 0.65;
      bezelPlate.position.z = 0.02;
      lensMesh.position.z = 0.16 + currentExplode * 0.55;
      coreCrystal.position.z = 0.24 + currentExplode * 0.95;

      nodeGroups.forEach((g, idx) => {
        const base = nodePositions[idx];
        const mult = 1 + currentExplode * 0.45;
        g.position.set(base[0] * mult, base[1] * mult, base[2] + currentExplode * 0.35);
        const isHighlighted = stageRef.current === 0 || stageRef.current === idx + 1;
        nodeAccentMats[idx].emissiveIntensity = isHighlighted ? 1.1 : 0.18;
        nodeAccentMats[idx].color.setHex(isHighlighted ? pc.base : 0x475569);
      });

      // Camera preset damping
      if (transitionCamRef.current) {
        if (presetRef.current === 'front') {
          targetCamPos.set(0, 2.25, 6.2);
          targetLook.set(0, 1.65, 0);
        } else if (presetRef.current === 'orbit') {
          targetCamPos.set(4.6, 2.75, 4.4);
          targetLook.set(0, 1.6, 0);
        } else {
          targetCamPos.set(0.01, 6.8, 2.4);
          targetLook.set(0, 1.5, 0);
        }
        const alpha = 1 - Math.exp(-6 * dt);
        camera.position.lerp(targetCamPos, alpha);
        controls.target.lerp(targetLook, alpha);
        if (camera.position.distanceTo(targetCamPos) < 0.03) {
          camera.position.copy(targetCamPos);
          controls.target.copy(targetLook);
          transitionCamRef.current = false;
        } else {
          needsAnotherFrame = true;
        }
      }

      return needsAnotherFrame;
    }

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function requestRender() {
      if (renderBusy) {
        renderDirty = true;
        return;
      }
      renderBusy = true;
      frameId = requestAnimationFrame(() => {
        renderDirty = false;
        const now = performance.now();
        const dt = Math.min(0.05, Math.max(0.001, (now - lastTime) / 1000));
        lastTime = now;
        const stillAnimating = applyVisualState(dt);
        controls.update();
        renderer.render(scene, camera);
        const done = () => {
          renderBusy = false;
          if (renderDirty || stillAnimating) requestRender();
        };
        if (isSoftwareGl) afterDraw(done);
        else done();
      });
    }

    requestRenderFnRef.current = requestRender;
    controls.addEventListener('change', requestRender);
    controls.addEventListener('start', () => {
      transitionCamRef.current = false;
    });

    const handleCanvasClick = (event: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(nodeClickTargets, false);
      if (hits.length > 0) {
        const stageId = hits[0].object.userData.stageId as number | undefined;
        if (stageId && onSelectStageRef.current) {
          onSelectStageRef.current(stageId);
        }
      }
    };
    renderer.domElement.addEventListener('click', handleCanvasClick);

    const handleResize = () => {
      if (!container) return;
      const w = container.clientWidth || 960;
      const h = container.clientHeight || 540;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
      requestRender();
    };
    window.addEventListener('resize', handleResize);

    const handleContextLost = (e: Event) => {
      e.preventDefault();
      setWebglUnavailable(true);
    };
    renderer.domElement.addEventListener('webglcontextlost', handleContextLost);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }
    requestRender();

    return () => {
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      window.removeEventListener('resize', handleResize);
      renderer.domElement.removeEventListener('click', handleCanvasClick);
      renderer.domElement.removeEventListener('webglcontextlost', handleContextLost);
      controls.dispose();
      brushedMap.dispose();
      shadowTex.dispose();
      floorGeo.dispose();
      floorMat.dispose();
      ringDecalGeo.dispose();
      ringDecalMat.dispose();
      plinthGeo.dispose();
      plinthMat.dispose();
      collarGeo.dispose();
      titaniumMat.dispose();
      backGeo.dispose();
      backMat.dispose();
      rimGeo.dispose();
      lensGeo.dispose();
      lensMat.dispose();
      orbitGeo.dispose();
      orbitMat.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  const selectedDetail = STAGE_DETAILS.find((s) => s.id === activeStage) || null;

  return (
    <div className="relative w-full h-[540px] md:h-[620px] rounded-2xl overflow-hidden border border-white/15 bg-[#060B19]">
      <div ref={mountRef} data-testid="three-shield-canvas" className="w-full h-full" />

      {webglUnavailable && (
        <div className="absolute inset-0 flex items-center justify-center bg-[#060B19] p-6 text-center text-slate-200">
          <div className="max-w-md space-y-2">
            <h3 className="text-lg font-semibold">3D Pipeline Inspection Fallback</h3>
            <p className="text-sm text-slate-400">
              WebGL context is unavailable on this device. All 4 Veridex stages (Detect, Certify, Contain, Escalate) remain active across the workbench.
            </p>
          </div>
        </div>
      )}

      <div className="pointer-events-none absolute top-4 left-4 right-4 flex flex-wrap items-start justify-between gap-3">
        <div className="pointer-events-auto rounded-xl border border-white/15 bg-[#080F24]/90 backdrop-blur-md px-3.5 py-2.5 text-slate-100">
          <div className="text-xs font-medium text-slate-400">
            {t('p3d.overviewPrefix')} <span className="font-semibold text-white">{tVerdict(posture)}</span>
          </div>
          {selectedDetail ? (
            <div className="mt-1 text-xs text-slate-300 max-w-md">
              <span className="font-semibold text-[#00F0FF]">{selectedDetail.title}</span> — {selectedDetail.detail}
            </div>
          ) : (
            <div className="mt-1 text-xs text-slate-300">{t('p3d.dragTip')}</div>
          )}
        </div>
      </div>

      <div className="absolute bottom-3 left-1/2 -translate-x-1/2 w-[min(900px,94%)] flex flex-col items-center">
        <button
          type="button"
          onClick={() => setDockCollapsed((v) => !v)}
          className="mb-1.5 rounded-t-lg border border-b-0 border-white/15 bg-[#080F24]/95 px-3 py-1 text-xs font-medium text-slate-200 hover:text-[#00F0FF] whitespace-nowrap"
        >
          {dockCollapsed ? t('p3d.showControls') : t('p3d.hideControls')}
        </button>

        {!dockCollapsed && (
          <div className="w-full rounded-xl border border-white/15 bg-[#080F24]/95 backdrop-blur-md px-4 py-3 text-slate-100 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-2 flex-wrap">
              {[0, 1, 2, 3, 4].map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => onSelectStage?.(st)}
                  className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                    activeStage === st
                      ? 'bg-[#00F0FF] text-[#060B19]'
                      : 'bg-white/5 text-slate-300 hover:bg-white/10'
                  }`}
                >
                  {st === 0 ? t('p3d.allStages') : `0${st}. ${['Detect', 'Certify', 'Contain', 'Escalate'][st - 1]}`}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-4 flex-wrap">
              <label className="flex items-center gap-2 text-xs text-slate-300 whitespace-nowrap">
                <span>{t('p3d.explodedView')}</span>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={explodeAmount}
                  onChange={(e) => setExplodeAmount(Number(e.target.value))}
                  className="w-24 accent-[#00F0FF]"
                />
              </label>

              <div className="flex items-center gap-1 bg-[#060B19] border border-white/10 p-0.5 rounded-lg">
                {(['front', 'orbit', 'top'] as const).map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setCameraPreset(preset)}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium capitalize whitespace-nowrap ${
                      cameraPreset === preset ? 'bg-white/15 text-[#00F0FF]' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {preset === 'front' ? t('p3d.camFront') : preset === 'orbit' ? t('p3d.camOrbit') : t('p3d.camTop')}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
